import { test } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SessionStore } from '../server/session.js';
import { MAX_SESSIONS, SESSION_IDLE_MS, SESSION_MAX_MS } from '../server/config.js';

async function tmpDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'we2fa-session-'));
}

test('create 后 get 能取回同一个 key', () => {
  const store = new SessionStore();
  const key = Buffer.alloc(32, 1);
  const { id } = store.create(key, 1000);
  assert.deepEqual(store.get(id, 2000).key, key);
});

test('未知 id 与非法 id 返回 null', () => {
  const store = new SessionStore();
  assert.equal(store.get('nonexistent', 1000), null);
  assert.equal(store.get(null, 1000), null);
  assert.equal(store.get(undefined, 1000), null);
  assert.equal(store.get('', 1000), null);
  assert.equal(store.get(12345, 1000), null);
});

test('destroy 后立即失效', () => {
  const store = new SessionStore();
  const { id } = store.create(Buffer.alloc(32), 1000);
  assert.equal(store.destroy(id), true);
  assert.equal(store.get(id, 1000), null);
  assert.equal(store.destroy(id), false);
});

test('空闲超时：距上次访问超过 SESSION_IDLE_MS 后失效', () => {
  // get 会续期，所以过期判定相对「上次访问」而非创建时间。
  // 两个断言各用独立会话：同一条会话上连续 get 会互相刷新 lastSeenAt，无法同时验证两个边界。
  const justAtLimit = new SessionStore();
  const a = justAtLimit.create(Buffer.alloc(32), 1000);
  assert.ok(justAtLimit.get(a.id, 1000 + SESSION_IDLE_MS), '距上次访问恰好 IDLE_MS 时仍应有效');

  const pastLimit = new SessionStore();
  const b = pastLimit.create(Buffer.alloc(32), 1000);
  assert.equal(pastLimit.get(b.id, 1000 + SESSION_IDLE_MS + 1), null, '距上次访问超过 IDLE_MS 应失效');
});

test('get 会续期：活跃使用不会因空闲超时而掉线（绝对超时内）', () => {
  const store = new SessionStore();
  const { id } = store.create(Buffer.alloc(32), 1000);

  let now = 1000;
  // 每轮间隔略小于 IDLE_MS，累计时长控制在 MAX_MS 之内（否则应由绝对超时接管）
  const step = SESSION_IDLE_MS - 1000;
  const rounds = Math.floor((SESSION_MAX_MS - 1000) / step) - 1;
  for (let i = 0; i < rounds; i += 1) {
    now += step;
    assert.ok(store.get(id, now), `第 ${i} 次续期后仍应有效（t=${now}）`);
  }
  assert.ok(now - 1000 < SESSION_MAX_MS, '测试全程应落在绝对超时之内');
});

test('绝对超时：即使一直活跃，超过 SESSION_MAX_MS 后失效', () => {
  const store = new SessionStore();
  const { id } = store.create(Buffer.alloc(32), 1000);

  let now = 1000;
  while (now - 1000 < SESSION_MAX_MS - 60000) {
    now += 60000;
    assert.ok(store.get(id, now), `t=${now} 仍应有效`);
  }
  now = 1000 + SESSION_MAX_MS + 1;
  assert.equal(store.get(id, now), null);
});

test('sweep 清理过期会话', () => {
  const store = new SessionStore();
  store.create(Buffer.alloc(32), 1000);
  store.create(Buffer.alloc(32), 1000);
  assert.equal(store.size, 2);
  store.sweep(1000 + SESSION_MAX_MS + 1);
  assert.equal(store.size, 0);
});

test('create 时自动 sweep，避免过期会话无限堆积', () => {
  const store = new SessionStore();
  store.create(Buffer.alloc(32), 1000);
  assert.equal(store.size, 1);
  store.create(Buffer.alloc(32), 1000 + SESSION_MAX_MS + 1);
  assert.equal(store.size, 1, '旧会话应已被清理');
});

// ── 落盘 ────────────────────────────────────────────────────────────

test('落盘后重新加载，同一个 Cookie 仍能取回同一个 key', async () => {
  const dir = await tmpDir();
  try {
    const key = Buffer.alloc(32, 7);
    const a = new SessionStore(dir);
    await a.load();
    const { id } = a.create(key, Date.now());
    await a.persist();

    const b = new SessionStore(dir);
    await b.load();
    const restored = b.get(id, Date.now());
    assert.ok(restored, '重启后应恢复会话');
    assert.deepEqual(restored.key, key);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('未传 dataDir 时不落盘', async () => {
  const store = new SessionStore();
  assert.equal(store.persisted, false);
  store.create(Buffer.alloc(32), 1000);
  await store.persist(); // 不应抛错，也不应写任何文件
  assert.equal(store.size, 1);
});

test('落盘文件损坏时丢弃全部会话，但不影响服务启动', async () => {
  const dir = await tmpDir();
  try {
    const a = new SessionStore(dir);
    await a.load();
    a.create(Buffer.alloc(32, 1), Date.now());
    await a.persist();
    await fs.writeFile(path.join(dir, 'sessions.json'), '{ not json', 'utf8');

    const b = new SessionStore(dir);
    await b.load();
    assert.equal(b.size, 0);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('包装密钥被替换后，旧会话解不开即全部丢弃', async () => {
  const dir = await tmpDir();
  try {
    const a = new SessionStore(dir);
    await a.load();
    const { id } = a.create(Buffer.alloc(32, 1), Date.now());
    await a.persist();
    // 换一把新的包装密钥
    await fs.writeFile(path.join(dir, 'session-key'), Buffer.alloc(32, 9).toString('base64'), 'utf8');

    const b = new SessionStore(dir);
    await b.load();
    assert.equal(b.get(id, Date.now()), null, '旧密钥加密的会话不应被恢复');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('落盘时过期会话不写入磁盘', async () => {
  const dir = await tmpDir();
  try {
    const a = new SessionStore(dir);
    await a.load();
    a.create(Buffer.alloc(32), Date.now() - SESSION_MAX_MS - 1000);
    await a.persist();

    const raw = JSON.parse(await fs.readFile(path.join(dir, 'sessions.json'), 'utf8'));
    assert.equal(raw.sessions.length, 0, '过期会话不应落盘');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('会话数超过上限时淘汰最久未活动的会话', async () => {
  const dir = await tmpDir();
  try {
    const store = new SessionStore(dir);
    await store.load();
    const now = Date.now();
    const ids = [];
    for (let i = 0; i < MAX_SESSIONS + 3; i += 1) {
      ids.push(store.create(Buffer.alloc(32, i), now + i).id);
    }
    assert.equal(store.size, MAX_SESSIONS);
    // 最早的 3 个应被淘汰
    for (const id of ids.slice(0, 3)) {
      assert.equal(store.get(id, now + 100), null);
    }
    assert.ok(store.get(ids[ids.length - 1], now + 100), '最新会话应保留');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('prune 按判定剔除会话并标记待写', async () => {
  const dir = await tmpDir();
  try {
    const store = new SessionStore(dir);
    await store.load();
    store.create(Buffer.alloc(32, 1), Date.now());
    store.create(Buffer.alloc(32, 2), Date.now());
    assert.equal(store.prune((key) => key[0] === 2), 1);
    assert.equal(store.size, 1);
    await store.persist();

    const reloaded = new SessionStore(dir);
    await reloaded.load();
    assert.equal(reloaded.size, 1, '被剔除的会话不应在重启后复活');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
