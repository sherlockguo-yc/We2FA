import { test, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server/app.js';
import { LOCK_LADDER, MIN_PASSWORD_LENGTH, SESSION_COOKIE } from '../server/config.js';
import { decodeBase32, totp } from '../server/totp.js';

const PASSWORD = 'correct horse battery staple';
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

let dir;
let app;
let server;
let base;
let initToken;

async function start() {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'we2fa-http-'));
  const created = createApp({ dataDir: dir });
  app = created.app;
  server = created.server;
  await app.init();
  initToken = await app.ensureInitToken();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
}

async function stop() {
  await new Promise((resolve) => server.close(resolve));
  await fs.rm(dir, { recursive: true, force: true });
}

async function call(pathname, { method = 'GET', body, cookie, csrf = true, origin } = {}) {
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    if (csrf) headers['X-Requested-With'] = 'we2fa';
    if (origin !== null) headers.Origin = origin ?? base;
  }
  const res = await fetch(`${base}${pathname}`, {
    method,
    headers,
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {})
  });
  const setCookie = res.headers.get('set-cookie');
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data, headers: res.headers, setCookie };
}

function cookieOf(setCookieHeader) {
  return setCookieHeader ? setCookieHeader.split(';')[0] : null;
}

async function initAndLogin() {
  const res = await call('/api/init', { method: 'POST', body: { initToken, password: PASSWORD } });
  assert.equal(res.status, 201);
  return cookieOf(res.setCookie);
}

// ── 静态资源与安全头 ────────────────────────────────────────────────

test('静态资源可访问且带安全响应头', async () => {
  await start();
  try {
    for (const p of ['/', '/app.js', '/style.css']) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, p);
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const csp = res.headers.get('content-security-policy');
      assert.ok(csp.includes("default-src 'none'"), 'CSP 应默认拒绝');
      assert.ok(csp.includes("frame-ancestors 'none'"));
      assert.ok(!csp.includes('unsafe-inline'), 'CSP 不应允许内联');
    }
  } finally {
    await stop();
  }
});

test('未知路径返回 404，不暴露目录结构', async () => {
  await start();
  try {
    for (const p of ['/../package.json', '/server/config.js', '/data/vault.json', '/api/unknown']) {
      const res = await call(p);
      assert.equal(res.status, 404, p);
      assert.ok(!JSON.stringify(res.data).includes('we2fa'), `404 响应不应泄漏路径：${p}`);
    }
  } finally {
    await stop();
  }
});

test('静态资源只接受 GET/HEAD', async () => {
  await start();
  try {
    const res = await call('/app.js', { method: 'POST', body: {} });
    assert.equal(res.status, 405);
  } finally {
    await stop();
  }
});

// ── 状态与初始化 ────────────────────────────────────────────────────

test('未初始化时 state 报告 initialized=false', async () => {
  await start();
  try {
    const res = await call('/api/state');
    assert.equal(res.status, 200);
    assert.equal(res.data.initialized, false);
    assert.equal(res.data.unlocked, false);
    assert.ok(typeof res.data.now === 'number');
  } finally {
    await stop();
  }
});

test('初始化需要正确令牌', async () => {
  await start();
  try {
    const bad = await call('/api/init', { method: 'POST', body: { initToken: 'wrong-token', password: PASSWORD } });
    assert.equal(bad.status, 403);

    const empty = await call('/api/init', { method: 'POST', body: { password: PASSWORD } });
    assert.equal(empty.status, 403);

    // 失败后仍可用正确令牌初始化
    const ok = await call('/api/init', { method: 'POST', body: { initToken, password: PASSWORD } });
    assert.equal(ok.status, 201);
  } finally {
    await stop();
  }
});

test('初始化拒绝过短的主密码', async () => {
  await start();
  try {
    const res = await call('/api/init', {
      method: 'POST',
      body: { initToken, password: 'a'.repeat(MIN_PASSWORD_LENGTH - 1) }
    });
    assert.equal(res.status, 400);
    assert.ok(res.data.error.includes(String(MIN_PASSWORD_LENGTH)));
  } finally {
    await stop();
  }
});

test('初始化成功后令牌文件被删除，且不可重复初始化', async () => {
  await start();
  try {
    await initAndLogin();
    const exists = await fs.access(path.join(dir, 'init-token')).then(() => true, () => false);
    assert.equal(exists, false, '初始化令牌文件应被删除');

    const again = await call('/api/init', { method: 'POST', body: { initToken, password: PASSWORD } });
    assert.equal(again.status, 409);
  } finally {
    await stop();
  }
});

test('初始化后直接进入已解锁状态', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const res = await call('/api/state', { cookie });
    assert.equal(res.data.initialized, true);
    assert.equal(res.data.unlocked, true);
  } finally {
    await stop();
  }
});

// ── 登录与限速 ──────────────────────────────────────────────────────

test('未初始化时登录返回 409', async () => {
  await start();
  try {
    const res = await call('/api/login', { method: 'POST', body: { password: PASSWORD } });
    assert.equal(res.status, 409);
  } finally {
    await stop();
  }
});

test('登录成功签发安全 Cookie', async () => {
  await start();
  try {
    await initAndLogin();
    const res = await call('/api/login', { method: 'POST', body: { password: PASSWORD } });
    assert.equal(res.status, 200);
    const sc = res.setCookie;
    assert.ok(sc.startsWith(`${SESSION_COOKIE}=`), `Cookie 名前缀不对：${sc}`);
    assert.ok(sc.includes('HttpOnly'));
    assert.ok(sc.includes('Secure'));
    assert.ok(sc.includes('SameSite=Strict'));
    assert.ok(sc.includes('Path=/'));
    assert.ok(!sc.toLowerCase().includes('domain='), '不应设置 Domain');
  } finally {
    await stop();
  }
});

test('错误主密码返回 401 且不泄漏任何密钥信息', async () => {
  await start();
  try {
    await initAndLogin();
    const res = await call('/api/login', { method: 'POST', body: { password: 'wrong password' } });
    assert.equal(res.status, 401);
    assert.equal(res.data.error, '主密码错误');
    assert.equal(res.setCookie, null, '失败时不应签发 Cookie');
    const body = JSON.stringify(res.data);
    assert.ok(!body.includes(SECRET) && !body.includes(PASSWORD));
  } finally {
    await stop();
  }
});

test('登录限速：达到阈值后即使密码正确也被拒', async () => {
  await start();
  try {
    await initAndLogin();
    for (let i = 0; i < LOCK_LADDER[0].failures; i += 1) {
      const res = await call('/api/login', { method: 'POST', body: { password: 'wrong' } });
      assert.equal(res.status, 401, `第 ${i + 1} 次`);
    }

    const locked = await call('/api/login', { method: 'POST', body: { password: PASSWORD } });
    assert.equal(locked.status, 429, '锁定期内正确密码也应被拒');
    assert.ok(locked.data.retryAfter > 0);
    assert.ok(locked.headers.get('retry-after'));
  } finally {
    await stop();
  }
});

test('限速状态落盘：重启服务后锁定仍生效', async () => {
  await start();
  try {
    await initAndLogin();
    for (let i = 0; i < LOCK_LADDER[0].failures; i += 1) {
      await call('/api/login', { method: 'POST', body: { password: 'wrong' } });
    }
    await new Promise((resolve) => server.close(resolve));

    // 同一数据目录重启
    const created = createApp({ dataDir: dir });
    app = created.app;
    server = created.server;
    await app.init();
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;

    const res = await call('/api/login', { method: 'POST', body: { password: PASSWORD } });
    assert.equal(res.status, 429, '重启后锁定不应被绕过');
  } finally {
    await stop();
  }
});

test('重启服务后会话仍然有效（落盘会话），且数据完好', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const added = await call('/api/accounts', {
      method: 'POST',
      cookie,
      body: { label: 'GitHub', secret: SECRET }
    });
    assert.equal(added.status, 201);
    await new Promise((resolve) => server.close(resolve));

    const created = createApp({ dataDir: dir });
    app = created.app;
    server = created.server;
    await app.init();
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;

    // 部署重启不应打断已登录用户：旧 Cookie 直接可用
    const afterRestart = await call('/api/accounts', { cookie });
    assert.equal(afterRestart.status, 200, '重启后旧会话应仍然有效');
    assert.equal(afterRestart.data.accounts.length, 1);
    assert.equal(afterRestart.data.accounts[0].label, 'GitHub');
    assert.equal(afterRestart.data.accounts[0].code.length, 6, '恢复的会话必须真能算出码');
    assert.equal((await call('/api/state', { cookie })).data.unlocked, true);
  } finally {
    await stop();
  }
});

test('登出后重启服务，旧 Cookie 依然无效', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const out = await call('/api/logout', { method: 'POST', cookie });
    assert.equal(out.status, 200);
    await new Promise((resolve) => server.close(resolve));

    const created = createApp({ dataDir: dir });
    app = created.app;
    server = created.server;
    await app.init();
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;

    // 登出必须已落盘：否则重启会把已注销的会话捞回来
    const replay = await call('/api/accounts', { cookie });
    assert.equal(replay.status, 401, '登出后重启不应复活会话');
  } finally {
    await stop();
  }
});

test('已认证请求会续期 Cookie，且落盘文件不含 Cookie 原值与明文主密钥', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const res = await call('/api/accounts', { cookie });
    assert.equal(res.status, 200);
    assert.ok(res.setCookie && res.setCookie.includes('Max-Age='), '应重发 Cookie 续期');
    assert.ok(!res.setCookie.includes('Max-Age=0'), '续期不应是清除');

    const rawId = decodeURIComponent(cookie.split('=')[1]);
    const sessionFile = await fs.readFile(path.join(dir, 'sessions.json'), 'utf8');
    assert.ok(!sessionFile.includes(rawId), '落盘文件不应含 Cookie 原值');
    assert.ok(!sessionFile.includes(PASSWORD), '落盘文件不应含主密码');

    const wrapKey = await fs.readFile(path.join(dir, 'session-key'), 'utf8');
    assert.ok(wrapKey.trim().length > 0, '应存在包装密钥');
    const stat = await fs.stat(path.join(dir, 'session-key'));
    assert.equal(stat.mode & 0o777, 0o600, '包装密钥权限应为 600');
  } finally {
    await stop();
  }
});

// ── CSRF ────────────────────────────────────────────────────────────

test('写操作缺少校验头一律 403', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    for (const [p, method] of [
      ['/api/accounts', 'POST'],
      ['/api/accounts/00000000000000000000000000000000', 'PATCH'],
      ['/api/accounts/00000000000000000000000000000000', 'DELETE'],
      ['/api/logout', 'POST']
    ]) {
      const res = await call(p, { method, cookie, csrf: false, body: {} });
      assert.equal(res.status, 403, `${method} ${p}`);
    }
  } finally {
    await stop();
  }
});

test('跨站 Origin 被拒绝', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const res = await call('/api/accounts', {
      method: 'POST',
      cookie,
      origin: 'https://evil.example.com',
      body: { label: 'X', secret: SECRET }
    });
    assert.equal(res.status, 403);
  } finally {
    await stop();
  }
});

// ── 条目 CRUD ───────────────────────────────────────────────────────

test('未登录访问 /api/accounts 返回 401', async () => {
  await start();
  try {
    await initAndLogin();
    const res = await call('/api/accounts');
    assert.equal(res.status, 401);
  } finally {
    await stop();
  }
});

test('增删改查完整流程，且码与独立计算一致', async () => {
  await start();
  try {
    const cookie = await initAndLogin();

    const added = await call('/api/accounts', {
      method: 'POST',
      cookie,
      body: { label: 'GitHub', secret: SECRET, issuer: 'GitHub', account: 'me' }
    });
    assert.equal(added.status, 201);
    const id = added.data.id;
    assert.match(id, /^[0-9a-f]{32}$/);

    const list = await call('/api/accounts', { cookie });
    assert.equal(list.data.accounts.length, 1);
    const acc = list.data.accounts[0];
    assert.equal(acc.label, 'GitHub');
    assert.equal(acc.code.length, 6);
    assert.ok(acc.remaining >= 1 && acc.remaining <= 30);
    // 码必须等于用同一时间戳独立计算的结果
    assert.equal(acc.code, totp(decodeBase32(SECRET), list.data.now));
    // 响应中不含任何密钥材料
    const body = JSON.stringify(list.data);
    assert.ok(!body.includes(SECRET) && !body.toLowerCase().includes('jbswy3dp'));
    assert.equal('secret' in acc, false);

    const patched = await call(`/api/accounts/${id}`, { method: 'PATCH', cookie, body: { label: 'GitHub 主号' } });
    assert.equal(patched.status, 200);
    assert.equal((await call('/api/accounts', { cookie })).data.accounts[0].label, 'GitHub 主号');

    const removed = await call(`/api/accounts/${id}`, { method: 'DELETE', cookie });
    assert.equal(removed.status, 200);
    assert.equal((await call('/api/accounts', { cookie })).data.accounts.length, 0);
  } finally {
    await stop();
  }
});

test('新增条目校验错误返回 400 与明确原因', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    for (const [body, code] of [
      [{ label: '', secret: SECRET }, 'BAD_LABEL'],
      [{ label: 'X', secret: '0189!' }, 'BAD_SECRET'],
      [{ label: 'X', secret: 'JBSWY3DP' }, 'BAD_SECRET'],
      [{ label: 'X', secret: SECRET, digits: 5 }, 'BAD_OPTIONS']
    ]) {
      const res = await call('/api/accounts', { method: 'POST', cookie, body });
      assert.equal(res.status, 400, JSON.stringify(body));
      assert.ok(res.data.error, '应给出错误原因');
    }
  } finally {
    await stop();
  }
});

test('操作不存在的条目返回 404', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const ghost = 'ffffffffffffffffffffffffffffffff';
    assert.equal((await call(`/api/accounts/${ghost}`, { method: 'PATCH', cookie, body: { label: 'x' } })).status, 404);
    assert.equal((await call(`/api/accounts/${ghost}`, { method: 'DELETE', cookie })).status, 404);
  } finally {
    await stop();
  }
});

test('非法条目 id 不会匹配到路由', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    for (const bad of ['../../etc/passwd', 'abc', 'ZZZZ'.repeat(8), '12345678901234567890123456789012345']) {
      const res = await call(`/api/accounts/${encodeURIComponent(bad)}`, { method: 'DELETE', cookie });
      assert.equal(res.status, 404, bad);
    }
  } finally {
    await stop();
  }
});

// ── 登出 ────────────────────────────────────────────────────────────

test('登出后 Cookie 被清除且会话失效', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const res = await call('/api/logout', { method: 'POST', cookie });
    assert.equal(res.status, 200);
    assert.ok(res.setCookie.includes('Max-Age=0'), '应清除 Cookie');

    const after = await call('/api/accounts', { cookie });
    assert.equal(after.status, 401);
    assert.equal((await call('/api/state', { cookie })).data.unlocked, false);
  } finally {
    await stop();
  }
});

test('登出后重放旧 Cookie 无效', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    await call('/api/logout', { method: 'POST', cookie });
    const replay = await call('/api/accounts', { cookie });
    assert.equal(replay.status, 401);
  } finally {
    await stop();
  }
});

// ── 请求体边界 ──────────────────────────────────────────────────────

test('超大请求体返回 413', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    const res = await fetch(`${base}/api/accounts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'we2fa',
        Cookie: cookie
      },
      body: JSON.stringify({ label: 'x'.repeat(64 * 1024), secret: SECRET })
    });
    assert.equal(res.status, 413);
  } finally {
    await stop();
  }
});

test('非法 JSON 与非对象 JSON 返回 400', async () => {
  await start();
  try {
    const cookie = await initAndLogin();
    for (const raw of ['not json', '[]', '"string"', 'null', '123']) {
      const res = await fetch(`${base}/api/accounts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'we2fa', Cookie: cookie },
        body: raw
      });
      assert.equal(res.status, 400, raw);
    }
  } finally {
    await stop();
  }
});

// ── 日志不泄漏 ──────────────────────────────────────────────────────

test('日志中不出现主密码、密钥与验证码', async () => {
  await start();
  const lines = [];
  const origLog = console.log;
  const origError = console.error;
  console.log = (...args) => lines.push(args.join(' '));
  console.error = (...args) => lines.push(args.join(' '));
  try {
    const cookie = await initAndLogin();
    await call('/api/accounts', { method: 'POST', cookie, body: { label: 'GitHub', secret: SECRET } });
    await call('/api/accounts', { cookie });
    await call('/api/login', { method: 'POST', body: { password: 'wrong-password-attempt' } });
    await call('/api/logout', { method: 'POST', cookie });

    const all = lines.join('\n');
    assert.ok(!all.includes(PASSWORD), '日志泄漏了主密码');
    assert.ok(!all.includes('wrong-password-attempt'), '日志泄漏了尝试的密码');
    assert.ok(!all.toLowerCase().includes('jbswy3dp'), '日志泄漏了 TOTP 密钥');
    assert.ok(!all.includes(SECRET));
    // 日志只应含方法/路径/状态/耗时
    assert.ok(all.includes('"p":"/api/accounts"'));
  } finally {
    console.log = origLog;
    console.error = origError;
    await stop();
  }
});
