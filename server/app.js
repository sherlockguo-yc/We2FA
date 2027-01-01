// HTTP 层：路由、会话 Cookie、CSRF 校验、安全响应头。
// 只用 node:http，无框架。

import { createServer } from 'node:http';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CSRF_HEADER,
  CSRF_VALUE,
  INIT_TOKEN_FILE,
  MAX_BODY_BYTES,
  MIN_PASSWORD_LENGTH,
  SESSION_COOKIE,
  SESSION_COOKIE_MAX_AGE
} from './config.js';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { checkVerifier, CryptoError } from './crypto.js';
import { RateLimiter } from './ratelimit.js';
import { SessionStore } from './session.js';
import { Vault, VaultError } from './vault.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

const STATIC_FILES = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/app.js', { file: 'app.js', type: 'text/javascript; charset=utf-8' }],
  ['/style.css', { file: 'style.css', type: 'text/css; charset=utf-8' }],
  // 图标：SVG 用于标签页，PNG 用于 iOS 主屏幕与 PWA，ico 兜底老浏览器
  ['/icons/icon.svg', { file: 'icons/icon.svg', type: 'image/svg+xml' }],
  ['/icons/icon-180.png', { file: 'icons/icon-180.png', type: 'image/png' }],
  ['/icons/icon-192.png', { file: 'icons/icon-192.png', type: 'image/png' }],
  ['/icons/icon-512.png', { file: 'icons/icon-512.png', type: 'image/png' }],
  ['/icons/icon-maskable-512.png', { file: 'icons/icon-maskable-512.png', type: 'image/png' }],
  ['/favicon.ico', { file: 'icons/favicon.ico', type: 'image/x-icon' }],
  ['/manifest.webmanifest', { file: 'manifest.webmanifest', type: 'application/manifest+json; charset=utf-8' }],
  ['/sw.js', { file: 'sw.js', type: 'text/javascript; charset=utf-8' }]
]);

// 全部响应都带的安全头。CSP 不允许内联脚本与样式，也不允许任何外部资源。
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Cross-Origin-Resource-Policy': 'same-origin'
};

export class App {
  constructor({ dataDir, now = () => Date.now() }) {
    this.dataDir = dataDir;
    this.now = now;
    this.vault = new Vault(dataDir);
    this.sessions = new SessionStore(dataDir);
    this.limiter = new RateLimiter(dataDir);
  }

  async init() {
    await this.vault.load();
    await this.limiter.load();
    await this.sessions.load();
    this.#dropStaleSessions();
  }

  /**
   * 恢复出来的会话必须仍能解开当前 vault：vault 被重新初始化（主密码换过）之后，
   * 旧会话持有的派生密钥已经作废，留着只会让界面显示一串「密钥不可用」。
   * 丢弃后立即落盘，避免下一次重启又把它们捞回来。
   */
  #dropStaleSessions() {
    if (!this.vault.initialized) {
      if (this.sessions.prune(() => false) > 0) void this.sessions.persist();
      return;
    }
    const verifier = this.vault.data.verifier;
    if (this.sessions.prune((key) => checkVerifier(key, verifier)) > 0) void this.sessions.persist();
  }

  /** 首次启动时生成初始化令牌：没有它就无法抢先初始化 vault。 */
  async ensureInitToken() {
    if (this.vault.initialized) return null;
    const file = path.join(this.dataDir, INIT_TOKEN_FILE);
    try {
      const existing = (await fs.readFile(file, 'utf8')).trim();
      if (existing.length >= 32) return existing;
    } catch {
      // 不存在或读不到：重新生成
    }
    const token = randomBytes(24).toString('base64url');
    const handle = await fs.open(file, 'w', 0o600);
    try {
      await handle.writeFile(token, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    return token;
  }

  #clientIp(req) {
    // 只监听回环，唯一来源是 cloudflared，它注入的 CF-Connecting-IP 可信。
    const cf = req.headers['cf-connecting-ip'];
    if (typeof cf === 'string' && cf.length > 0) return cf;
    return req.socket.remoteAddress || 'unknown';
  }

  #readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let rejected = false;
      req.on('data', (chunk) => {
        if (rejected) return;
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          rejected = true;
          // 不能 req.destroy()：那会掐断连接，客户端拿不到 413 响应体（表现为 ECONNRESET）。
          // 只停止累积并正常走完响应；剩余数据交给 Node 自行丢弃。
          reject(new HttpError(413, '请求体过大'));
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (!rejected) resolve(Buffer.concat(chunks));
      });
      req.on('error', () => {
        if (!rejected) reject(new HttpError(400, '请求读取失败'));
      });
    });
  }

  async #readJson(req) {
    const buf = await this.#readBody(req);
    if (buf.length === 0) return {};
    try {
      const parsed = JSON.parse(buf.toString('utf8'));
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new HttpError(400, '请求体必须是 JSON 对象');
      }
      return parsed;
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(400, '请求体不是合法 JSON');
    }
  }

  #sessionId(req) {
    const cookie = req.headers.cookie;
    if (!cookie) return null;
    for (const part of cookie.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const name = part.slice(0, idx).trim();
      if (name === SESSION_COOKIE) return decodeURIComponent(part.slice(idx + 1).trim());
    }
    return null;
  }

  /**
   * 取会话，失败抛 401。成功时重发 Cookie 把浏览器侧的寿命续到空闲窗口：
   * 不续期的话 Cookie 会在登录后固定 30 天到期，哪怕用户每天都用。
   */
  #requireSession(req, res) {
    const id = this.#sessionId(req);
    const s = this.sessions.get(id, this.now());
    if (!s) throw new HttpError(401, '会话已过期，请重新登录');
    res.setHeader('Set-Cookie', this.#cookieHeader(id, SESSION_COOKIE_MAX_AGE));
    return s;
  }

  /**
   * 写操作的 CSRF 校验：SameSite=Strict 已经挡掉跨站 Cookie 发送，
   * 这里再要求自定义头与同源 Origin —— 浏览器不会自动附带自定义头，跨站表单过不来。
   */
  #assertCsrf(req) {
    if (req.headers[CSRF_HEADER] !== CSRF_VALUE) {
      throw new HttpError(403, '缺少请求校验头');
    }
    const origin = req.headers.origin;
    const host = req.headers.host;
    if (origin && host) {
      let originHost;
      try {
        originHost = new URL(origin).host;
      } catch {
        throw new HttpError(403, 'Origin 不合法');
      }
      if (originHost !== host) throw new HttpError(403, '跨站请求被拒绝');
    }
  }

  #cookieHeader(id, maxAge) {
    const parts = [
      `${SESSION_COOKIE}=${encodeURIComponent(id)}`,
      'Path=/',
      'HttpOnly',
      'Secure',
      'SameSite=Strict'
    ];
    if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);
    return parts.join('; ');
  }

  async handle(req, res) {
    const start = Date.now();
    let status = 500;
    try {
      status = await this.#route(req, res);
    } catch (err) {
      status = err instanceof HttpError || err instanceof VaultError ? err.status || 400 : 500;
      const message =
        err instanceof HttpError || err instanceof VaultError
          ? err.message
          : err instanceof CryptoError
            ? '服务器繁忙，请稍后重试'
            : '服务器内部错误';
      if (status >= 500) {
        // 只记错误类型，不记请求体 —— 请求体里可能有主密码或 TOTP 密钥。
        console.error(JSON.stringify({ t: new Date().toISOString(), event: 'error', name: err.name, code: err.code }));
      }
      this.#sendJson(res, status, { error: message });
    } finally {
      // 日志只含方法、路径、状态、耗时：不含请求体、响应体、任何 header。
      console.log(
        JSON.stringify({
          t: new Date().toISOString(),
          m: req.method,
          p: (req.url || '').split('?')[0],
          s: status,
          ms: Date.now() - start
        })
      );
    }
  }

  async #route(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname;
    const method = req.method;

    if (STATIC_FILES.has(pathname)) {
      if (method !== 'GET' && method !== 'HEAD') throw new HttpError(405, '方法不允许');
      return this.#serveStatic(req, res, STATIC_FILES.get(pathname));
    }

    if (pathname === '/api/state' && method === 'GET') {
      const session = this.sessions.get(this.#sessionId(req), this.now());
      this.#sendJson(res, 200, {
        initialized: this.vault.initialized,
        unlocked: Boolean(session),
        now: this.now()
      });
      return 200;
    }

    if (pathname === '/api/init' && method === 'POST') {
      this.#assertCsrf(req);
      const body = await this.#readJson(req);
      return this.#handleInit(req, res, body);
    }

    if (pathname === '/api/login' && method === 'POST') {
      this.#assertCsrf(req);
      const body = await this.#readJson(req);
      return this.#handleLogin(req, res, body);
    }

    if (pathname === '/api/logout' && method === 'POST') {
      this.#assertCsrf(req);
      // 先落盘再回响应：登出的意图必须立刻生效，不能等下一次定时刷盘
      if (this.sessions.destroy(this.#sessionId(req))) await this.sessions.persist();
      res.setHeader('Set-Cookie', this.#cookieHeader('', 0));
      this.#sendJson(res, 200, { ok: true });
      return 200;
    }

    if (pathname === '/api/accounts') {
      if (method === 'GET') {
        const session = this.#requireSession(req, res);
        const view = this.vault.view(session.key, this.now());
        this.#sendJson(res, 200, view);
        return 200;
      }
      if (method === 'POST') {
        this.#assertCsrf(req);
        const session = this.#requireSession(req, res);
        const body = await this.#readJson(req);
        const id = await this.vault.addAccount(session.key, body);
        const view = this.vault.view(session.key, this.now());
        this.#sendJson(res, 201, { id, ...view });
        return 201;
      }
      throw new HttpError(405, '方法不允许');
    }

    const accountMatch = /^\/api\/accounts\/([0-9a-f]{32})$/.exec(pathname);
    if (accountMatch) {
      const id = accountMatch[1];
      if (method === 'PATCH') {
        this.#assertCsrf(req);
        const session = this.#requireSession(req, res);
        const body = await this.#readJson(req);
        await this.vault.updateAccount(session.key, id, body);
        this.#sendJson(res, 200, { id });
        return 200;
      }
      if (method === 'DELETE') {
        this.#assertCsrf(req);
        const session = this.#requireSession(req, res);
        await this.vault.removeAccount(session.key, id);
        this.#sendJson(res, 200, { ok: true });
        return 200;
      }
      throw new HttpError(405, '方法不允许');
    }

    throw new HttpError(404, '未找到');
  }

  async #handleInit(req, res, body) {
    if (this.vault.initialized) throw new HttpError(409, '已经初始化过了');

    const token = await this.ensureInitToken();
    const provided = typeof body.initToken === 'string' ? body.initToken.trim() : '';
    if (!token || !provided || !constantTimeEquals(provided, token)) {
      throw new HttpError(403, '初始化令牌不正确');
    }

    const password = body.password;
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
      throw new HttpError(400, `主密码至少 ${MIN_PASSWORD_LENGTH} 个字符`);
    }

    const key = await this.vault.initialize(password);
    await fs.rm(path.join(this.dataDir, INIT_TOKEN_FILE), { force: true });

    const { id } = this.sessions.create(key, this.now());
    await this.sessions.persist();
    res.setHeader('Set-Cookie', this.#cookieHeader(id, SESSION_COOKIE_MAX_AGE));
    this.#sendJson(res, 201, { ok: true });
    return 201;
  }

  async #handleLogin(req, res, body) {
    if (!this.vault.initialized) throw new HttpError(409, '尚未初始化');

    const ip = this.#clientIp(req);
    const check = this.limiter.check(ip, this.now());
    if (check.locked) {
      res.setHeader('Retry-After', String(check.retryAfter));
      this.#sendJson(res, 429, {
        error: `登录尝试过于频繁，请 ${check.retryAfter} 秒后再试`,
        retryAfter: check.retryAfter
      });
      return 429;
    }

    const password = body.password;
    if (typeof password !== 'string' || password.length === 0) {
      throw new HttpError(400, '请输入主密码');
    }

    let key;
    try {
      key = await this.vault.unlock(password);
    } catch (err) {
      if (err instanceof VaultError && err.code === 'BAD_PASSWORD') {
        const rec = await this.limiter.recordFailure(ip, this.now());
        const after = this.limiter.check(ip, this.now());
        const payload = { error: '主密码错误' };
        if (after.locked) {
          payload.retryAfter = after.retryAfter;
          res.setHeader('Retry-After', String(after.retryAfter));
        }
        payload.failures = rec.failures;
        this.#sendJson(res, 401, payload);
        return 401;
      }
      throw err;
    }

    await this.limiter.recordSuccess(ip, this.now());
    const { id } = this.sessions.create(key, this.now());
    await this.sessions.persist();
    res.setHeader('Set-Cookie', this.#cookieHeader(id, SESSION_COOKIE_MAX_AGE));
    this.#sendJson(res, 200, { ok: true });
    return 200;
  }

  async #serveStatic(req, res, entry) {
    let content;
    try {
      content = await fs.readFile(path.join(PUBLIC_DIR, entry.file));
    } catch {
      throw new HttpError(404, '未找到');
    }
    res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': entry.type });
    res.end(req.method === 'HEAD' ? undefined : content);
    return 200;
  }

  #sendJson(res, status, body) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload)
    });
    res.end(payload);
  }
}

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
  }
}

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function createApp(options) {
  const app = new App(options);
  const server = createServer((req, res) => {
    app.handle(req, res).catch(() => {
      if (!res.headersSent) {
        res.writeHead(500, { ...SECURITY_HEADERS, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: '服务器内部错误' }));
      } else {
        res.end();
      }
    });
  });
  return { app, server };
}
