import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RateLimiter } from '../server/ratelimit.js';
import { LOCK_LADDER } from '../server/config.js';

let dir;
let limiter;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'we2fa-rate-'));
  limiter = new RateLimiter(dir);
  await limiter.load();
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

test('新 IP 不受限', () => {
  const c = limiter.check('1.2.3.4', 1000);
  assert.equal(c.locked, false);
  assert.equal(c.failures, 0);
});

test('失败未达阈值前不锁定', async () => {
  for (let i = 0; i < LOCK_LADDER[0].failures - 1; i += 1) {
    await limiter.recordFailure('1.2.3.4', 1000 + i);
  }
  assert.equal(limiter.check('1.2.3.4', 2000).locked, false);
  assert.equal(limiter.check('1.2.3.4', 2000).failures, LOCK_LADDER[0].failures - 1);
});

test('达到第一档阈值即锁定，到期后自动解除', async () => {
  const start = 1000;
  for (let i = 0; i < LOCK_LADDER[0].failures; i += 1) {
    await limiter.recordFailure('1.2.3.4', start + i);
  }
  const locked = limiter.check('1.2.3.4', start + 100);
  assert.equal(locked.locked, true);
  assert.ok(locked.retryAfter > 0 && locked.retryAfter <= LOCK_LADDER[0].seconds);

  const afterExpiry = start + LOCK_LADDER[0].seconds * 1000 + 1000;
  assert.equal(limiter.check('1.2.3.4', afterExpiry).locked, false, '锁到期后应解除');
});

test('阶梯退避：失败越多锁得越久', async () => {
  const ip = '5.6.7.8';
  let now = 1000;
  const lockDurations = [];
  for (const step of LOCK_LADDER) {
    while (limiter.check(ip, now).failures < step.failures) {
      await limiter.recordFailure(ip, now);
      now += 1;
    }
    const c = limiter.check(ip, now);
    assert.equal(c.locked, true);
    lockDurations.push(c.retryAfter);
  }
  for (let i = 1; i < lockDurations.length; i += 1) {
    assert.ok(lockDurations[i] > lockDurations[i - 1], `第 ${i} 档应比前一档更久：${lockDurations}`);
  }
});

test('限速状态落盘：重启服务后锁定依然生效', async () => {
  // 用真实时间基准：锁定时长是相对 now 的，落盘后再用假时间比较会误判为「已过期」
  const now = Date.now();
  for (let i = 0; i < LOCK_LADDER[0].failures; i += 1) {
    await limiter.recordFailure('1.2.3.4', now + i);
  }

  const reloaded = new RateLimiter(dir);
  await reloaded.load();
  const c = reloaded.check('1.2.3.4', now + 100);
  assert.equal(c.locked, true, '重启后锁定不应被重置');
  assert.equal(c.failures, LOCK_LADDER[0].failures);
});

test('登录成功后清空该 IP 的计数', async () => {
  await limiter.recordFailure('1.2.3.4', 1000);
  await limiter.recordFailure('1.2.3.4', 1001);
  await limiter.recordSuccess('1.2.3.4', 1002);
  assert.equal(limiter.check('1.2.3.4', 1003).failures, 0);

  const reloaded = new RateLimiter(dir);
  await reloaded.load();
  assert.equal(reloaded.check('1.2.3.4', 1004).failures, 0);
});

test('不同 IP 互不影响', async () => {
  for (let i = 0; i < LOCK_LADDER[0].failures; i += 1) {
    await limiter.recordFailure('1.1.1.1', 1000 + i);
  }
  assert.equal(limiter.check('1.1.1.1', 1100).locked, true);
  assert.equal(limiter.check('2.2.2.2', 1100).locked, false);
});

test('过期条目被清理，避免无限增长', async () => {
  await limiter.recordFailure('1.2.3.4', 1000);
  limiter.prune(1000 + 8 * 24 * 60 * 60 * 1000);
  assert.equal(limiter.check('1.2.3.4', 1000).failures, 0);
});

test('伪造大量 IP 不会让状态文件无限膨胀', async () => {
  for (let i = 0; i < 1500; i += 1) {
    await limiter.recordFailure(`10.0.${Math.floor(i / 256)}.${i % 256}`, 1000 + i);
  }
  const raw = await fs.readFile(path.join(dir, 'auth-state.json'), 'utf8');
  const parsed = JSON.parse(raw);
  assert.ok(Object.keys(parsed).length <= 1000, `条目数 ${Object.keys(parsed).length} 超过上限`);
});

test('状态文件损坏时回退为空状态而不是崩溃', async () => {
  await fs.writeFile(path.join(dir, 'auth-state.json'), 'not json at all');
  const reloaded = new RateLimiter(dir);
  await reloaded.load();
  assert.equal(reloaded.check('1.2.3.4', 1000).locked, false);
});

test('auth-state.json 权限为 600', async () => {
  await limiter.recordFailure('1.2.3.4', 1000);
  const stat = await fs.stat(path.join(dir, 'auth-state.json'));
  assert.equal(stat.mode & 0o777, 0o600);
});
