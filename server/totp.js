// RFC 4226 (HOTP) / RFC 6238 (TOTP) 与 RFC 4648 base32。
// 只用 node:crypto，无第三方依赖。

import { createHmac } from 'node:crypto';
import {
  ALLOWED_ALGORITHMS,
  ALLOWED_DIGITS,
  ALLOWED_PERIODS,
  TOTP_DEFAULTS
} from './config.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export class TotpError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TotpError';
  }
}

/** 归一化用户输入的 base32：去空白与连字符、转大写。 */
export function normalizeBase32(input) {
  if (typeof input !== 'string') throw new TotpError('密钥必须是字符串');
  const cleaned = input.replace(/[\s-]/g, '').toUpperCase();
  // 容忍用户连同填充符一起粘贴进来
  return cleaned.replace(/=+$/, '');
}

/**
 * 解码 base32。非法字符抛 TotpError。
 * 不要求输入长度是 8 的倍数：末组不足 8 字符时按剩余 bit 截断，与主流实现一致。
 */
export function decodeBase32(input) {
  const normalized = normalizeBase32(input);
  if (normalized.length === 0) throw new TotpError('密钥为空');

  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of normalized) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new TotpError(`密钥含非法字符：${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 校验并返回 TOTP 参数；越界抛 TotpError。 */
export function normalizeTotpOptions({ digits, period, algorithm } = {}) {
  const d = digits === undefined || digits === null || digits === '' ? TOTP_DEFAULTS.digits : Number(digits);
  const p = period === undefined || period === null || period === '' ? TOTP_DEFAULTS.period : Number(period);
  const a = algorithm ? String(algorithm).toUpperCase().replace(/^SHA-?/, 'SHA') : TOTP_DEFAULTS.algorithm;

  if (!ALLOWED_DIGITS.includes(d)) throw new TotpError('位数只能是 6、7 或 8');
  if (!ALLOWED_PERIODS.includes(p)) throw new TotpError('周期只能是 15、30 或 60 秒');
  if (!ALLOWED_ALGORITHMS.includes(a)) throw new TotpError('算法只能是 SHA1、SHA256 或 SHA512');
  return { digits: d, period: p, algorithm: a };
}

/** RFC 4226 HOTP：counter 为整数（可用 BigInt）。 */
export function hotp(secret, counter, { digits = 6, algorithm = 'SHA1' } = {}) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));

  const hash = createHmac(`sha${algorithm.slice(3)}`.toLowerCase(), secret).update(msg).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  const binary =
    ((hash[offset] & 0x7f) << 24) |
    (hash[offset + 1] << 16) |
    (hash[offset + 2] << 8) |
    hash[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, '0');
}

/** RFC 6238 TOTP：timestampMs 为毫秒时间戳。 */
export function totp(secret, timestampMs, options = {}) {
  const { digits, period, algorithm } = normalizeTotpOptions(options);
  const counter = Math.floor(timestampMs / 1000 / period);
  return hotp(secret, counter, { digits, algorithm });
}

/** 当前码的剩余有效秒数（1..period）。 */
export function remainingSeconds(timestampMs, period = 30) {
  const elapsed = Math.floor(timestampMs / 1000) % period;
  return period - elapsed;
}
