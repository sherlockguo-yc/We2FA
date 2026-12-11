import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  CryptoError,
  checkVerifier,
  decrypt,
  deriveKey,
  encrypt,
  makeVerifier,
  newId,
  newSalt,
  newSessionId,
  normalizePassword
} from '../server/crypto.js';

const PASSWORD = 'correct horse battery staple';

test('同一密码 + 同一 salt 派生出相同密钥', async () => {
  const salt = newSalt();
  const a = await deriveKey(PASSWORD, salt);
  const b = await deriveKey(PASSWORD, salt);
  assert.equal(a.length, 32);
  assert.deepEqual(a, b);
});

test('salt 不同则密钥不同', async () => {
  const a = await deriveKey(PASSWORD, newSalt());
  const b = await deriveKey(PASSWORD, newSalt());
  assert.notDeepEqual(a, b);
});

test('密码不同则密钥不同', async () => {
  const salt = newSalt();
  const a = await deriveKey(PASSWORD, salt);
  const b = await deriveKey('wrong password entirely', salt);
  assert.notDeepEqual(a, b);
});

test('encrypt/decrypt 往返一致', async () => {
  const key = await deriveKey(PASSWORD, newSalt());
  const plain = Buffer.from('JBSWY3DPEHPK3PXP', 'utf8');
  const blob = encrypt(key, plain);
  assert.deepEqual(decrypt(key, blob), plain);
});

test('每次加密的 IV 不同（相同明文产出不同密文）', async () => {
  const key = await deriveKey(PASSWORD, newSalt());
  const a = encrypt(key, 'same plaintext');
  const b = encrypt(key, 'same plaintext');
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ct, b.ct);
});

test('错误密钥解密失败，且不泄漏明文', async () => {
  const key = await deriveKey(PASSWORD, newSalt());
  const wrong = await deriveKey('another password', newSalt());
  const blob = encrypt(key, 'secret material');
  assert.throws(() => decrypt(wrong, blob), CryptoError);
});

test('密文被篡改则认证失败（IV / ct / tag 任一）', async () => {
  const key = await deriveKey(PASSWORD, newSalt());
  const blob = encrypt(key, 'secret material');

  const badCt = { ...blob, ct: Buffer.from('tampered').toString('base64') };
  assert.throws(() => decrypt(key, badCt), CryptoError);

  const badTag = { ...blob, tag: Buffer.alloc(16, 1).toString('base64') };
  assert.throws(() => decrypt(key, badTag), CryptoError);

  const badIv = { ...blob, iv: Buffer.alloc(12, 7).toString('base64') };
  assert.throws(() => decrypt(key, badIv), CryptoError);
});

test('密文格式错误时抛 BAD_BLOB 而不是崩溃', async () => {
  const key = await deriveKey(PASSWORD, newSalt());
  assert.throws(() => decrypt(key, null), (e) => e.code === 'BAD_BLOB');
  assert.throws(() => decrypt(key, { iv: 'x', ct: 'y', tag: 'z' }), (e) => e.code === 'BAD_BLOB');
  assert.throws(() => decrypt(key, {}), (e) => e.code === 'BAD_BLOB');
});

test('verifier：正确密钥通过，错误密钥拒绝', async () => {
  const salt = newSalt();
  const key = await deriveKey(PASSWORD, salt);
  const verifier = makeVerifier(key);
  assert.equal(checkVerifier(key, verifier), true);
  assert.equal(checkVerifier(await deriveKey('wrong', salt), verifier), false);
  assert.equal(checkVerifier(Buffer.alloc(32, 9), verifier), false);
});

test('normalizePassword 做 NFKC 归一化：不同输入形式得到同一密钥', async () => {
  // "é" 的两种 Unicode 表示：预组合（U+00E9）与分解（U+0065 U+0301）
  const composed = 'pass\u00e9word123';
  const decomposed = 'passe\u0301word123';
  assert.notEqual(composed, decomposed);
  assert.equal(normalizePassword(composed), normalizePassword(decomposed));

  const salt = newSalt();
  assert.deepEqual(await deriveKey(composed, salt), await deriveKey(decomposed, salt));
});

test('并发派生有上限：第 3 个立即被拒（BUSY）', async () => {
  const salt = newSalt();
  const first = deriveKey(PASSWORD, salt);
  const second = deriveKey(PASSWORD, salt);
  await assert.rejects(() => deriveKey(PASSWORD, salt), (e) => e.code === 'BUSY');
  await Promise.all([first, second]);
  // 前两个完成后再次派生应恢复可用
  await deriveKey(PASSWORD, salt);
});

test('session id 与条目 id 随机且足够长', () => {
  const ids = new Set();
  for (let i = 0; i < 200; i += 1) {
    const sid = newSessionId();
    assert.ok(sid.length >= 40, `session id 太短：${sid.length}`);
    ids.add(sid);
    const aid = newId();
    assert.match(aid, /^[0-9a-f]{32}$/);
  }
  assert.equal(ids.size, 200);
});
