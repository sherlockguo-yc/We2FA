// 登录限速：按 IP 记录失败次数，达到阈值即锁定，阶梯式退避。
// 状态落盘 —— 否则「重启服务」就成了绕过限速的开关。

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { AUTH_STATE_FILE, LOCK_LADDER, MAX_TRACKED_IPS, RATE_STATE_TTL_MS } from './config.js';

export class RateLimiter {
  constructor(dataDir) {
    this.file = path.join(dataDir, AUTH_STATE_FILE);
    this.state = {};
  }

  async load() {
    try {
      const raw = await fs.readFile(this.file, 'utf8');
      const parsed = JSON.parse(raw);
      this.state = parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      this.state = {};
    }
    this.prune(Date.now());
  }

  async save() {
    const tmp = `${this.file}.tmp-${process.pid}-${Date.now()}`;
    const handle = await fs.open(tmp, 'w', 0o600);
    try {
      await handle.writeFile(JSON.stringify(this.state), 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fs.rename(tmp, this.file);
  }

  /** 清理过期条目并限制总量，避免被大量伪造 IP 撑爆。 */
  prune(nowMs) {
    for (const [ip, rec] of Object.entries(this.state)) {
      if (nowMs - (rec.updatedAt || 0) > RATE_STATE_TTL_MS) delete this.state[ip];
    }
    const keys = Object.keys(this.state);
    if (keys.length > MAX_TRACKED_IPS) {
      keys
        .sort((a, b) => (this.state[a].updatedAt || 0) - (this.state[b].updatedAt || 0))
        .slice(0, keys.length - MAX_TRACKED_IPS)
        .forEach((ip) => delete this.state[ip]);
    }
  }

  /** 该 IP 当前是否被锁。返回 { locked, retryAfter, failures }。 */
  check(ip, nowMs = Date.now()) {
    const rec = this.state[ip];
    if (!rec) return { locked: false, retryAfter: 0, failures: 0 };
    if (rec.lockedUntil && rec.lockedUntil > nowMs) {
      return {
        locked: true,
        retryAfter: Math.ceil((rec.lockedUntil - nowMs) / 1000),
        failures: rec.failures
      };
    }
    return { locked: false, retryAfter: 0, failures: rec.failures || 0 };
  }

  /** 记录一次失败，达到阈值则按阶梯加锁。 */
  async recordFailure(ip, nowMs = Date.now()) {
    const rec = this.state[ip] || { failures: 0, lockedUntil: 0, updatedAt: nowMs };
    rec.failures += 1;
    rec.updatedAt = nowMs;

    let lockSeconds = 0;
    for (const step of LOCK_LADDER) {
      if (rec.failures >= step.failures) lockSeconds = step.seconds;
    }
    if (lockSeconds > 0) rec.lockedUntil = nowMs + lockSeconds * 1000;

    this.state[ip] = rec;
    this.prune(nowMs);
    await this.save();
    return { failures: rec.failures, lockedUntil: rec.lockedUntil };
  }

  /** 登录成功后清空该 IP 的失败计数。 */
  async recordSuccess(ip, nowMs = Date.now()) {
    if (this.state[ip]) {
      delete this.state[ip];
      await this.save();
    }
  }
}
