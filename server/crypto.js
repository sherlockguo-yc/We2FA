// 主密码 → 派生密钥 → AES-256-GCM 加解密。
// 主密码本身永不落盘、永不进日志。
// 派生出的主密钥在会话落盘时会被「包装密钥」加密后写入磁盘（见 session.js），
// 因此磁盘上不会出现明文主密钥，但也意味着拿到包装密钥就能解开 vault。

import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scrypt as scryptCb,
  timingSafeEqual
} from 'node:crypto';
import { KDF, MAX_CONCURRENT_KDF, VERIFIER_PLAINTEXT } from './config.js';

export class CryptoError extends Error {
  constructor(message, code = 'CRYPTO_ERROR') {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

/**
 * 归一化主密码后再派生。
 * 原因：macOS 与 iOS 对带重音/全角的字符可能送出不同的 Unicode 组合形式，
 * 若不做归一化，用户在手机上输入「同一个」密码会派生不出同一个密钥 ——
 * 而主密码忘了/对不上意味着整个 vault 不可恢复，所以这里必须统一。
 */
export function normalizePassword(password) {
  if (typeof password !== 'string') throw new CryptoError('主密码必须是字符串', 'BAD_PASSWORD');
  return password.normalize('NFKC');
}

let activeKdf = 0;

/**
 * scrypt 派生主密钥。
 * 并发上限 MAX_CONCURRENT_KDF：单次占用约 32MiB，放任并发会打爆内存。
 * 超限时直接拒绝而不是排队 —— 排队只会让内存与延迟一起堆积。
 */
export function deriveKey(password, salt, params = KDF) {
  if (activeKdf >= MAX_CONCURRENT_KDF) {
    return Promise.reject(new CryptoError('服务器繁忙，请稍后重试', 'BUSY'));
  }
  activeKdf += 1;
  return new Promise((resolve, reject) => {
    scryptCb(
      normalizePassword(password),
      salt,
      params.keylen,
      { N: params.N, r: params.r, p: params.p, maxmem: params.maxmem },
      (err, key) => {
        activeKdf -= 1;
        if (err) reject(new CryptoError(`密钥派生失败：${err.message}`));
        else resolve(key);
      }
    );
  });
}

export function newSalt() {
  return randomBytes(16);
}

/** AES-256-GCM 加密，返回可直接 JSON 序列化的 { iv, ct, tag }（均为 base64）。 */
export function encrypt(key, plaintext) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  return {
    iv: iv.toString('base64'),
    ct: ct.toString('base64'),
    tag: cipher.getAuthTag().toString('base64')
  };
}

/**
 * AES-256-GCM 解密。认证标签不匹配（含密钥错误、密文被篡改）抛 CryptoError。
 * GCM 的标签校验是常量时间比较，密码错误与密文损坏在这里不可区分。
 */
export function decrypt(key, blob) {
  if (!blob || typeof blob !== 'object') throw new CryptoError('密文格式错误', 'BAD_BLOB');
  let iv;
  let ct;
  let tag;
  try {
    iv = Buffer.from(blob.iv, 'base64');
    ct = Buffer.from(blob.ct, 'base64');
    tag = Buffer.from(blob.tag, 'base64');
  } catch {
    throw new CryptoError('密文格式错误', 'BAD_BLOB');
  }
  if (iv.length !== 12 || tag.length !== 16) throw new CryptoError('密文格式错误', 'BAD_BLOB');

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new CryptoError('解密失败：主密码错误或数据已损坏', 'AUTH_FAILED');
  }
}

/** 生成校验块：用派生密钥加密一段固定明文，登录时能解开即证明主密码正确。 */
export function makeVerifier(key) {
  return encrypt(key, VERIFIER_PLAINTEXT);
}

/** 校验主密码是否正确。返回 true/false，不抛异常。 */
export function checkVerifier(key, verifier) {
  try {
    const plain = decrypt(key, verifier);
    const expected = Buffer.from(VERIFIER_PLAINTEXT, 'utf8');
    if (plain.length !== expected.length) return false;
    return timingSafeEqual(plain, expected);
  } catch {
    return false;
  }
}

export function newSessionId() {
  return randomBytes(32).toString('base64url');
}

export function newId() {
  return randomBytes(16).toString('hex');
}
