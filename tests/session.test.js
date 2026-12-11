import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionStore } from '../server/session.js';
import { SESSION_IDLE_MS, SESSION_MAX_MS } from '../server/config.js';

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
