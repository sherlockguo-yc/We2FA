// 会话存储：内存 Map + 可选落盘。
//
// 落盘的目的：部署重启、崩溃自愈之后，已登录的用户不必重新输主密码。
// 做法：
//   1. 首次使用时生成一把本机随机包装密钥，写入 data/session-key（权限 600）
//   2. 每个会话的派生主密钥用包装密钥做 AES-256-GCM 包裹后写入 data/sessions.json
//   3. 磁盘上只存会话 id 的 SHA-256，不存 Cookie 原值
//   4. 读盘时解不开、已过期、密钥与当前 vault 不匹配的会话一律丢弃
//
// 安全边界的变化必须说清楚：包装密钥与 sessions.json 同在 data/ 目录下，
// 能读到这两个文件的人，可以在不知道主密码的情况下解开 vault。
// 相比「主密钥只在内存」的旧模型，磁盘失窃的代价从「拿到密文」扩大到「拿到明文」。
// 这是为便利性做的显式取舍，不是疏漏。

import { createHash, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import {
  MAX_SESSIONS,
  SESSION_FILE,
  SESSION_IDLE_MS,
  SESSION_KEY_FILE,
  SESSION_MAX_MS
} from './config.js';
import { decrypt, encrypt, newSessionId } from './crypto.js';

const SESSION_FILE_VERSION = 1;
const KEY_LENGTH = 32;

/** 磁盘上不存 Cookie 原值：只存它的 SHA-256，拿到文件也凑不出可用的 Cookie。 */
function hashId(id) {
  return createHash('sha256').update(id, 'utf8').digest('base64url');
}

export class SessionStore {
  /** @type {Map<string, { key: Buffer, createdAt: number, lastSeenAt: number }>} */
  #sessions = new Map();
  #dataDir = null;
  #wrapKey = null;
  #dirty = false;
  #writeChain = Promise.resolve();

  /** 传入 dataDir 即启用落盘；不传则纯内存（测试与临时使用）。 */
  constructor(dataDir) {
    this.#dataDir = dataDir ?? null;
  }

  get persisted() {
    return this.#dataDir !== null;
  }

  // ── 落盘 ──────────────────────────────────────────────────────────

  #sessionFile() {
    return path.join(this.#dataDir, SESSION_FILE);
  }

  #keyFile() {
    return path.join(this.#dataDir, SESSION_KEY_FILE);
  }

  /**
   * 读盘恢复会话。文件不存在 / 结构不对 / 单条解不开，都只丢数据不抛错 ——
   * 会话丢失的代价只是「用户重新输一次密码」，不能让服务起不来。
   */
  async load() {
    if (!this.#dataDir) return;
    this.#wrapKey = await this.#loadOrCreateWrapKey();

    let parsed;
    try {
      parsed = JSON.parse(await fs.readFile(this.#sessionFile(), 'utf8'));
    } catch {
      this.#sessions.clear();
      return;
    }
    if (!parsed || parsed.version !== SESSION_FILE_VERSION || !Array.isArray(parsed.sessions)) {
      this.#sessions.clear();
      return;
    }

    const now = Date.now();
    this.#sessions.clear();
    for (const rec of parsed.sessions) {
      if (!rec || typeof rec.idHash !== 'string') continue;
      let key;
      try {
        key = decrypt(this.#wrapKey, rec.key);
      } catch {
        continue; // 包装密钥换过，或记录被篡改
      }
      if (!Buffer.isBuffer(key) || key.length !== KEY_LENGTH) continue;
      const createdAt = Number(rec.createdAt);
      const lastSeenAt = Number(rec.lastSeenAt);
      if (!Number.isFinite(createdAt) || !Number.isFinite(lastSeenAt)) continue;
      const s = { key, createdAt, lastSeenAt };
      if (this.#expired(s, now)) continue;
      this.#sessions.set(rec.idHash, s);
    }
    this.#enforceLimit();
    // 读盘过程可能丢掉过期/解不开的记录，标记为待写让下一次刷盘把文件修正回来
    this.#dirty = true;
  }

  /** 包装密钥：读不到或长度不对就重新生成（重新生成后旧会话自然解不开，被丢弃）。 */
  async #loadOrCreateWrapKey() {
    const file = this.#keyFile();
    try {
      const raw = (await fs.readFile(file, 'utf8')).trim();
      const buf = Buffer.from(raw, 'base64');
      if (buf.length === KEY_LENGTH) return buf;
    } catch {
      // 不存在或读不到：重新生成
    }
    const key = randomBytes(KEY_LENGTH);
    await fs.mkdir(this.#dataDir, { recursive: true, mode: 0o700 });
    await writeFileAtomic(file, key.toString('base64'));
    // 旧会话是用旧包装密钥加密的，新密钥下必然解不开
    this.#sessions.clear();
    return key;
  }

  /**
   * 把当前会话写入磁盘。先 sweep 掉已过期的记录 —— 否则过期会话会被原样写回磁盘，
   * 下次读盘时又靠过期判定丢弃，白白让文件带着无用数据。
   * 有改动才写；写操作串行排队，避免并发写互相覆盖。
   * 写失败只记录，不影响内存中的会话 —— 服务仍然可用，最坏结果是重启后要重新登录。
   */
  async persist(nowMs = Date.now()) {
    if (!this.#dataDir || !this.#wrapKey || !this.#dirty) return;
    this.sweep(nowMs);
    this.#dirty = false;
    const payload = JSON.stringify({
      version: SESSION_FILE_VERSION,
      sessions: [...this.#sessions.entries()].map(([idHash, s]) => ({
        idHash,
        key: encrypt(this.#wrapKey, s.key),
        createdAt: s.createdAt,
        lastSeenAt: s.lastSeenAt
      }))
    });
    const file = this.#sessionFile();
    this.#writeChain = this.#writeChain
      .then(() => writeFileAtomic(file, payload))
      .catch((err) => {
        console.error(
          JSON.stringify({ t: new Date().toISOString(), event: 'session-persist-failed', name: err.name })
        );
      });
    await this.#writeChain;
  }

  // ── 内存操作 ──────────────────────────────────────────────────────

  /** 新建会话，返回 { id, key }。id 是交给 Cookie 的原值，磁盘上只留它的哈希。 */
  create(key, nowMs = Date.now()) {
    const id = newSessionId();
    this.sweep(nowMs);
    this.#sessions.set(hashId(id), { key, createdAt: nowMs, lastSeenAt: nowMs });
    // 先插入再裁剪：否则第 MAX+1 个会话会让总数停在 MAX+1，上限形同虚设
    this.#enforceLimit();
    this.#dirty = true;
    return { id, key };
  }

  /** 取会话并顺带续期；过期返回 null。 */
  get(id, nowMs = Date.now()) {
    if (!id || typeof id !== 'string') return null;
    const idHash = hashId(id);
    const s = this.#sessions.get(idHash);
    if (!s) return null;
    if (this.#expired(s, nowMs)) {
      this.#sessions.delete(idHash);
      this.#dirty = true;
      return null;
    }
    s.lastSeenAt = nowMs;
    this.#dirty = true;
    return s;
  }

  destroy(id) {
    if (!id) return false;
    const removed = this.#sessions.delete(hashId(id));
    if (removed) this.#dirty = true;
    return removed;
  }

  /**
   * 用调用方给定的判定剔除会话。用于恢复会话后校验密钥是否仍匹配当前 vault：
   * vault 被重新初始化（主密码换了）之后，旧会话的密钥解不开任何东西，
   * 留着只会让界面显示一串「密钥不可用」。
   */
  prune(predicate) {
    let removed = 0;
    for (const [idHash, s] of this.#sessions) {
      if (!predicate(s.key)) {
        this.#sessions.delete(idHash);
        removed += 1;
      }
    }
    if (removed > 0) this.#dirty = true;
    return removed;
  }

  #expired(s, nowMs) {
    return nowMs - s.lastSeenAt > SESSION_IDLE_MS || nowMs - s.createdAt > SESSION_MAX_MS;
  }

  /** 超出上限时淘汰最久未活动的会话，避免文件随登录次数无限增长。 */
  #enforceLimit() {
    if (this.#sessions.size <= MAX_SESSIONS) return;
    const byOldest = [...this.#sessions.entries()].sort((a, b) => a[1].lastSeenAt - b[1].lastSeenAt);
    for (const [idHash] of byOldest.slice(0, this.#sessions.size - MAX_SESSIONS)) {
      this.#sessions.delete(idHash);
      this.#dirty = true;
    }
  }

  sweep(nowMs = Date.now()) {
    for (const [idHash, s] of this.#sessions) {
      if (this.#expired(s, nowMs)) {
        this.#sessions.delete(idHash);
        this.#dirty = true;
      }
    }
  }

  get size() {
    return this.#sessions.size;
  }
}

/** 原子写：写临时文件 → fsync → rename，进程中途被杀不会留下半截文件。 */
async function writeFileAtomic(file, content) {
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  const handle = await fs.open(tmp, 'w', 0o600);
  try {
    await handle.writeFile(content, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fs.rename(tmp, file);
  await fs.chmod(file, 0o600).catch(() => {});
}
