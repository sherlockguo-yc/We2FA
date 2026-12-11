import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  TotpError,
  decodeBase32,
  hotp,
  normalizeBase32,
  normalizeTotpOptions,
  remainingSeconds,
  totp
} from '../server/totp.js';

// RFC 6238 Appendix B 官方向量（8 位输出）。种子由 Python 独立生成并交叉核对。
const SEEDS = {
  SHA1: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  SHA256: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA',
  SHA512:
    'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA'
};

const VECTORS = [
  { t: 59, SHA1: '94287082', SHA256: '46119246', SHA512: '90693936' },
  { t: 1111111109, SHA1: '07081804', SHA256: '68084774', SHA512: '25091201' },
  { t: 1111111111, SHA1: '14050471', SHA256: '67062674', SHA512: '99943326' },
  { t: 1234567890, SHA1: '89005924', SHA256: '91819424', SHA512: '93441116' },
  { t: 2000000000, SHA1: '69279037', SHA256: '90698825', SHA512: '38618901' },
  { t: 20000000000, SHA1: '65353130', SHA256: '77737706', SHA512: '47863826' }
];

test('RFC 6238 官方向量：三种算法 × 六个时间点', () => {
  for (const v of VECTORS) {
    for (const algorithm of ['SHA1', 'SHA256', 'SHA512']) {
      const got = totp(decodeBase32(SEEDS[algorithm]), v.t * 1000, { digits: 8, period: 30, algorithm });
      assert.equal(got, v[algorithm], `t=${v.t} ${algorithm}`);
    }
  }
});

test('RFC 4226 HOTP 向量（counter 0..9）', () => {
  const secret = Buffer.from('12345678901234567890', 'ascii');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  expected.forEach((exp, counter) => {
    assert.equal(hotp(secret, counter, { digits: 6, algorithm: 'SHA1' }), exp, `counter=${counter}`);
  });
});

test('6 位输出是 8 位输出的后 6 位（GitHub 用 6 位）', () => {
  const secret = decodeBase32(SEEDS.SHA1);
  assert.equal(totp(secret, 59000), '287082');
});

test('normalizeBase32 容忍空格、连字符、小写与填充符', () => {
  const clean = 'JBSWY3DPEHPK3PXP';
  for (const input of [
    'JBSWY3DPEHPK3PXP',
    'jbswy3dpehpk3pxp',
    'JBSW Y3DP EHPK 3PXP',
    'JBSW-Y3DP-EHPK-3PXP',
    'JBSWY3DPEHPK3PXP===='
  ]) {
    assert.equal(normalizeBase32(input), clean, input);
    assert.deepEqual(decodeBase32(input), decodeBase32(clean), input);
  }
});

test('decodeBase32 拒绝非法字符与空输入', () => {
  assert.throws(() => decodeBase32(''), TotpError);
  assert.throws(() => decodeBase32('   '), TotpError);
  // 0、1、8、9 不在 base32 字母表内
  assert.throws(() => decodeBase32('JBSWY3DP0HPK3PXP'), TotpError);
  assert.throws(() => decodeBase32('JBSWY3DP1HPK3PXP'), TotpError);
  assert.throws(() => decodeBase32('JBSWY3DP8HPK3PXP'), TotpError);
  assert.throws(() => decodeBase32('JBSWY3DP9HPK3PXP'), TotpError);
  assert.throws(() => decodeBase32(12345), TotpError);
});

test('normalizeTotpOptions 越界即拒绝', () => {
  assert.deepEqual(normalizeTotpOptions(), { digits: 6, period: 30, algorithm: 'SHA1' });
  assert.deepEqual(normalizeTotpOptions({ digits: '8', period: '60', algorithm: 'sha-256' }), {
    digits: 8,
    period: 60,
    algorithm: 'SHA256'
  });
  assert.throws(() => normalizeTotpOptions({ digits: 5 }), TotpError);
  assert.throws(() => normalizeTotpOptions({ digits: 9 }), TotpError);
  assert.throws(() => normalizeTotpOptions({ period: 45 }), TotpError);
  assert.throws(() => normalizeTotpOptions({ algorithm: 'MD5' }), TotpError);
});

test('remainingSeconds 在周期边界的表现', () => {
  assert.equal(remainingSeconds(0, 30), 30);
  assert.equal(remainingSeconds(29999, 30), 1);
  assert.equal(remainingSeconds(30000, 30), 30);
  assert.equal(remainingSeconds(59999, 30), 1);
  assert.equal(remainingSeconds(60000, 30), 30);
  assert.equal(remainingSeconds(0, 60), 60);
  assert.equal(remainingSeconds(59000, 60), 1);
});

test('周期不同则码不同，算法不同则码不同', () => {
  const secret = decodeBase32(SEEDS.SHA1);
  const a = totp(secret, 59000, { period: 30 });
  const b = totp(secret, 59000, { period: 60 });
  const c = totp(secret, 59000, { period: 30, algorithm: 'SHA256' });
  assert.notEqual(a, b);
  assert.notEqual(a, c);
});

test('码定长补零（首位为 0 时不被吞掉）', () => {
  const secret = decodeBase32(SEEDS.SHA1);
  for (const t of [1111111109, 1234567890]) {
    const code = totp(secret, t * 1000);
    assert.equal(code.length, 6, `t=${t} code=${code}`);
  }
});
