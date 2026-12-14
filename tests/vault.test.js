import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Vault, VaultError } from '../server/vault.js';
import { decodeBase32, totp } from '../server/totp.js';

const PASSWORD = 'correct horse battery staple';
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'; // 20 字节

let dir;
let vault;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'we2fa-vault-'));
  vault = new Vault(dir);
  await vault.load();
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

test('未初始化时 initialized 为 false', () => {
  assert.equal(vault.initialized, false);
});

test('initialize 后落盘，且 vault.json 中不含明文主密码与明文密钥', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'GitHub', secret: SECRET, issuer: 'GitHub', account: 'me' });

  const raw = await fs.readFile(path.join(dir, 'vault.json'), 'utf8');
  assert.ok(!raw.includes(PASSWORD), 'vault 中出现了明文主密码');
  assert.ok(!raw.includes(SECRET), 'vault 中出现了明文 TOTP 密钥');
  assert.ok(!raw.toLowerCase().includes('jbswy3dp'), 'vault 中出现了小写形式的 TOTP 密钥');
  assert.ok(raw.includes('"verifier"'));
  assert.ok(raw.includes('"accounts"'));
});

test('重新加载后可解锁，且码与独立计算一致', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'GitHub', secret: SECRET });

  const reloaded = new Vault(dir);
  await reloaded.load();
  assert.equal(reloaded.initialized, true);

  const key2 = await reloaded.unlock(PASSWORD);
  const now = 1_700_000_000_000;
  const view = reloaded.view(key2, now);
  assert.equal(view.accounts.length, 1);
  assert.equal(view.accounts[0].code, totp(decodeBase32(SECRET), now));
  assert.equal(view.accounts[0].code.length, 6);
});

test('unlock 拒绝错误主密码', async () => {
  await vault.initialize(PASSWORD);
  await assert.rejects(() => vault.unlock('wrong password'), (e) => e.code === 'BAD_PASSWORD' && e.status === 401);
});

test('initialize 不可重复调用', async () => {
  await vault.initialize(PASSWORD);
  await assert.rejects(() => vault.initialize('another password 123'), (e) => e.code === 'ALREADY_INITIALIZED');
});

test('view 返回值不含密钥材料', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'GitHub', secret: SECRET });
  const view = vault.view(key, 1_700_000_000_000);
  const serialized = JSON.stringify(view);
  assert.ok(!serialized.includes(SECRET));
  assert.ok(!serialized.toLowerCase().includes('jbswy3dp'));
  for (const acc of view.accounts) {
    assert.equal('secret' in acc, false);
    assert.equal('iv' in acc, false);
  }
});

test('view 需要 key：无 key 抛 LOCKED', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'GitHub', secret: SECRET });
  assert.throws(() => vault.view(null, Date.now()), (e) => e.code === 'LOCKED');
});

test('addAccount 校验：名称必填、密钥合法、密钥长度', async () => {
  const key = await vault.initialize(PASSWORD);

  await assert.rejects(() => vault.addAccount(key, { label: '  ', secret: SECRET }), (e) => e.code === 'BAD_LABEL');
  await assert.rejects(() => vault.addAccount(key, { label: 'X', secret: 'not-base32-0189!' }), (e) => e.code === 'BAD_SECRET');
  // 8 字符 = 5 字节，低于 10 字节硬门槛
  await assert.rejects(() => vault.addAccount(key, { label: 'X', secret: 'JBSWY3DP' }), (e) => e.code === 'BAD_SECRET');
  await assert.rejects(() => vault.addAccount(key, { label: 'X', secret: SECRET, digits: 5 }), (e) => e.code === 'BAD_OPTIONS');
  await assert.rejects(() => vault.addAccount(key, { label: 'X', secret: SECRET, period: 45 }), (e) => e.code === 'BAD_OPTIONS');
});

// 回归测试：GitHub 实际签发的 setup key 是 16 个 base32 字符 = 10 字节 = 80 bit，
// 低于 RFC 4226 R6 的 128 bit 下限。早期版本按 RFC 设门槛，导致 GitHub 2FA 完全无法录入。
// 密钥由服务商生成、用户无从选择，因此 10 字节必须被接受。
test('GitHub 真实长度的密钥（16 字符 / 80 bit）可以录入并正常算码', async () => {
  const key = await vault.initialize(PASSWORD);
  const githubKey = 'JG5DLGXXDC7QMY7H';
  assert.equal(decodeBase32(githubKey).length, 10, '前提：16 字符应解码为 10 字节');

  const id = await vault.addAccount(key, { label: 'GitHub', secret: githubKey });
  assert.match(id, /^[0-9a-f]{32}$/);

  const now = 1_700_000_000_000;
  const view = vault.view(key, now);
  assert.equal(view.accounts.length, 1);
  assert.equal(view.accounts[0].unavailable, false);
  assert.equal(view.accounts[0].code, totp(decodeBase32(githubKey), now));
  assert.equal(view.accounts[0].code.length, 6);
});

test('错误提示用字符数表述，并给出当前实际字符数', async () => {
  const key = await vault.initialize(PASSWORD);
  const err = await vault.addAccount(key, { label: 'X', secret: 'JBSWY3DP' }).catch((e) => e);
  assert.equal(err.code, 'BAD_SECRET');
  assert.match(err.message, /至少需要 16 个字符/, '应说明所需的字符数');
  assert.match(err.message, /当前 8 个/, '应给出当前字符数');
});

test('addAccount 接受带空格/小写的密钥，并归一化参数', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, {
    label: 'GitHub',
    secret: '  jbsw y3dp-ehpk 3pxp jbsw y3dp-ehpk 3pxp ',
    digits: '8',
    period: '60',
    algorithm: 'sha256'
  });
  const view = vault.view(key, 1_700_000_000_000);
  assert.equal(view.accounts[0].digits, 8);
  assert.equal(view.accounts[0].period, 60);
  assert.equal(view.accounts[0].algorithm, 'SHA256');
  assert.equal(view.accounts[0].code.length, 8);
});

test('updateAccount 只能改展示字段，不改密钥', async () => {
  const key = await vault.initialize(PASSWORD);
  const id = await vault.addAccount(key, { label: 'GitHub', secret: SECRET, issuer: 'GitHub', account: 'me' });

  await vault.updateAccount(key, id, { label: 'GitHub 主号', issuer: 'GitHub Inc', account: 'me2' });
  let view = vault.view(key, 1_700_000_000_000);
  assert.equal(view.accounts[0].label, 'GitHub 主号');
  assert.equal(view.accounts[0].issuer, 'GitHub Inc');
  assert.equal(view.accounts[0].account, 'me2');
  assert.equal(view.accounts[0].code, totp(decodeBase32(SECRET), 1_700_000_000_000), '密钥不应被改动');

  // patch 里带 secret 也应被忽略
  await vault.updateAccount(key, id, { secret: 'JBSWY3DPEHPK3PXQ' });
  view = vault.view(key, 1_700_000_000_000);
  assert.equal(view.accounts[0].code, totp(decodeBase32(SECRET), 1_700_000_000_000));

  await assert.rejects(() => vault.updateAccount(key, id, { label: '' }), (e) => e.code === 'BAD_LABEL');
  await assert.rejects(() => vault.updateAccount(key, 'ffffffffffffffffffffffffffffffff', { label: 'x' }), (e) => e.code === 'NOT_FOUND');
});

test('removeAccount 删除条目，不存在则 404', async () => {
  const key = await vault.initialize(PASSWORD);
  const id = await vault.addAccount(key, { label: 'GitHub', secret: SECRET });
  await vault.addAccount(key, { label: 'AWS', secret: SECRET });

  await vault.removeAccount(key, id);
  const view = vault.view(key, Date.now());
  assert.equal(view.accounts.length, 1);
  assert.equal(view.accounts[0].label, 'AWS');

  await assert.rejects(() => vault.removeAccount(key, id), (e) => e.code === 'NOT_FOUND' && e.status === 404);
});

test('label 超长被截断到 64 字符', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'x'.repeat(500), secret: SECRET });
  const view = vault.view(key, Date.now());
  assert.equal(view.accounts[0].label.length, 64);
});

test('单条密钥损坏只影响该条目（标记 unavailable），其余正常', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: '好的', secret: SECRET });
  await vault.addAccount(key, { label: '坏的', secret: SECRET });

  // 直接篡改磁盘上第二条的密文，模拟损坏
  const file = path.join(dir, 'vault.json');
  const parsed = JSON.parse(await fs.readFile(file, 'utf8'));
  parsed.accounts[1].secret.ct = Buffer.from('tampered').toString('base64');
  await fs.writeFile(file, JSON.stringify(parsed));

  const reloaded = new Vault(dir);
  await reloaded.load();
  const key2 = await reloaded.unlock(PASSWORD);
  const view = reloaded.view(key2, 1_700_000_000_000);

  assert.equal(view.accounts[0].unavailable, false);
  assert.equal(view.accounts[0].code, totp(decodeBase32(SECRET), 1_700_000_000_000));
  assert.equal(view.accounts[1].unavailable, true);
  assert.equal(view.accounts[1].code, null);
});

test('vault 结构损坏时抛 CORRUPT 而不是当作未初始化', async () => {
  await fs.writeFile(path.join(dir, 'vault.json'), '{"version":99}');
  const broken = new Vault(dir);
  await assert.rejects(() => broken.load(), (e) => e.code === 'CORRUPT');
});

test('vault.json 权限为 600、data 目录为 700', async () => {
  const key = await vault.initialize(PASSWORD);
  await vault.addAccount(key, { label: 'GitHub', secret: SECRET });
  const fileStat = await fs.stat(path.join(dir, 'vault.json'));
  const dirStat = await fs.stat(dir);
  assert.equal(fileStat.mode & 0o777, 0o600);
  assert.equal(dirStat.mode & 0o777, 0o700);
});

test('save 是原子的：临时文件不会残留', async () => {
  const key = await vault.initialize(PASSWORD);
  for (let i = 0; i < 5; i += 1) {
    await vault.addAccount(key, { label: `svc-${i}`, secret: SECRET });
  }
  const entries = await fs.readdir(dir);
  assert.equal(entries.filter((e) => e.includes('.tmp-')).length, 0);
  assert.equal(vault.view(key, Date.now()).accounts.length, 5);
});

test('未解锁时所有写操作都被拒绝', async () => {
  await vault.initialize(PASSWORD);
  await assert.rejects(() => vault.addAccount(null, { label: 'X', secret: SECRET }), (e) => e.code === 'LOCKED');
  await assert.rejects(() => vault.removeAccount(null, 'abc'), (e) => e.code === 'LOCKED');
});

test('VaultError 是可识别的错误类型', async () => {
  await vault.initialize(PASSWORD);
  const err = await vault.unlock('nope').catch((e) => e);
  assert.ok(err instanceof VaultError);
  assert.equal(err.status, 401);
});
