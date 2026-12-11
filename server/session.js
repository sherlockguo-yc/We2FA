// 会话只在内存里。进程重启 → 会话全丢 → 自动回到锁定态。
// 这是刻意的：重启后不需要任何「清理旧会话」的动作，也不会有落盘的会话可被窃取。

import { SESSION_IDLE_MS, SESSION_MAX_MS } from './config.js';
import { newSessionId } from './crypto.js';

export class SessionStore {
  #sessions = new Map();

  /** 新建会话，返回 { id, key }。 */
  create(key, nowMs = Date.now()) {
    const id = newSessionId();
    this.#sessions.set(id, { key, createdAt: nowMs, lastSeenAt: nowMs });
    this.sweep(nowMs);
    return { id, key };
  }

  /** 取会话并顺带续期；过期返回 null。 */
  get(id, nowMs = Date.now()) {
    if (!id || typeof id !== 'string') return null;
    const s = this.#sessions.get(id);
    if (!s) return null;
    if (this.#expired(s, nowMs)) {
      this.#sessions.delete(id);
      return null;
    }
    s.lastSeenAt = nowMs;
    return s;
  }

  destroy(id) {
    if (!id) return false;
    return this.#sessions.delete(id);
  }

  #expired(s, nowMs) {
    return nowMs - s.lastSeenAt > SESSION_IDLE_MS || nowMs - s.createdAt > SESSION_MAX_MS;
  }

  sweep(nowMs = Date.now()) {
    for (const [id, s] of this.#sessions) {
      if (this.#expired(s, nowMs)) this.#sessions.delete(id);
    }
  }

  get size() {
    return this.#sessions.size;
  }
}
