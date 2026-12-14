// 集中管理所有可调常量。环境变量只用于端口与数据目录，其余一律写死：
// 这些值直接决定安全边界，开放成环境变量等于多一条被误配的路径。

export const PORT = Number(process.env.PORT || 5177);
// 只监听回环：唯一入口是 cloudflared 隧道，局域网内其它设备无法直连。
export const HOST = '127.0.0.1';

export const DATA_DIR = process.env.WE2FA_DATA_DIR || 'data';
export const VAULT_FILE = 'vault.json';
export const AUTH_STATE_FILE = 'auth-state.json';
export const INIT_TOKEN_FILE = 'init-token';

// ── 主密码 ────────────────────────────────────────────────────────────
export const MIN_PASSWORD_LENGTH = 12;
// scrypt 参数：N=32768, r=8 时单次派生占用约 32MiB 内存、耗时约 0.1–0.3s，
// 对暴力破解足够昂贵；maxmem 显式放大到 64MiB，Node 默认的 32MiB 会卡在边界上。
export const KDF = { N: 32768, r: 8, p: 1, keylen: 32, maxmem: 64 * 1024 * 1024 };
// 同时最多 2 个 scrypt 派生在进行：每个占 32MiB，放任并发会打爆内存并拖死事件循环。
export const MAX_CONCURRENT_KDF = 2;
export const VERIFIER_PLAINTEXT = 'we2fa-vault-v1';

// ── 会话 ──────────────────────────────────────────────────────────────
// 空闲 30 天 / 绝对 90 天：取码是低频操作（几天一次），1 小时的空闲窗口等于每次都要
// 重新输主密码。绝对上限仍然存在 —— 会话不是永久的。
export const SESSION_IDLE_MS = 30 * 24 * 60 * 60 * 1000;
export const SESSION_MAX_MS = 90 * 24 * 60 * 60 * 1000;
export const SESSION_COOKIE = '__Host-we2fa_sid';
// Cookie 自身也要有寿命，否则它是「浏览器会话级」的：关掉浏览器、手机杀后台就丢，
// 服务端会话还在也白搭。取空闲窗口，登录后每次已认证请求都会重发 Cookie 续期。
export const SESSION_COOKIE_MAX_AGE = Math.floor(SESSION_IDLE_MS / 1000);
export const CSRF_HEADER = 'x-requested-with';
export const CSRF_VALUE = 'we2fa';

// ── 会话落盘 ──────────────────────────────────────────────────────────
// 会话跨进程重启保留：部署、崩溃自愈都不再打断已登录的用户。
// 代价是安全前提变了 —— 能读到 data/session-key 与 data/sessions.json 的人，
// 可以在不知道主密码的情况下解开 vault。这是产品取舍：便利性换掉了
// 「主密钥只在内存」这条保证，磁盘失窃的爆炸半径从「拿到密文」扩大到「拿到明文」。
export const SESSION_FILE = 'sessions.json';
export const SESSION_KEY_FILE = 'session-key';
// 续期不必每次请求都写盘：前端每 30 秒拉一次码，落盘粒度 5 分钟足够，
// 崩溃时最多丢失几分钟的 lastSeenAt，对 30 天的空闲窗口没有影响。
export const SESSION_FLUSH_INTERVAL_MS = 5 * 60 * 1000;
// 落盘后文件会随登录次数增长；超出上限时淘汰最久未活动的会话。
export const MAX_SESSIONS = 20;

// ── 登录限速 ──────────────────────────────────────────────────────────
// 失败次数达到阈值即锁定；阈值越高锁得越久（阶梯式退避）。
export const LOCK_LADDER = [
  { failures: 5, seconds: 60 },
  { failures: 7, seconds: 300 },
  { failures: 10, seconds: 900 },
  { failures: 15, seconds: 3600 }
];
export const MAX_TRACKED_IPS = 1000;
export const RATE_STATE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// ── TOTP 默认值（GitHub 使用标准参数）────────────────────────────────
export const TOTP_DEFAULTS = { digits: 6, period: 30, algorithm: 'SHA1' };
export const ALLOWED_DIGITS = [6, 7, 8];
export const ALLOWED_PERIODS = [15, 30, 60];
export const ALLOWED_ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

// 密钥长度分两档，含义不同：
//
// MIN_SECRET_BYTES —— 硬门槛，低于此一律拒绝。
//   10 字节（80 bit）对应 16 个 base32 字符，这正是 GitHub 实际签发的长度。
//   密钥由服务商生成、用户无从选择，若按 RFC 的 128 bit 设门槛，GitHub 2FA 将完全无法录入。
//   10 字节仍远超暴力破解的现实可行范围（2^80），且配合登录限速与主密码加密存储。
//
// RFC_MIN_SECRET_BYTES —— RFC 4226 R6 的 MUST 下限（128 bit）。
//   低于此值不是错误（很多真实服务如此），但应在界面上提示用户。
export const MIN_SECRET_BYTES = 10;
export const RFC_MIN_SECRET_BYTES = 16;

export const MAX_LABEL_LENGTH = 64;
export const MAX_ACCOUNTS = 200;
export const MAX_BODY_BYTES = 16 * 1024;

// ── 时钟 ──────────────────────────────────────────────────────────────
// 服务端与浏览器时间差超过该值时提示：TOTP 依赖服务端时钟，差值过大算出的码不会被接受。
export const CLOCK_SKEW_WARN_MS = 20 * 1000;
