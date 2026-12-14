// vault 存取：主密码校验、条目增删改查、原子落盘。
// 磁盘上的 vault.json 是密文 —— 主密码与 TOTP 密钥的明文都不在这里。

import { promises as fs } from 'node:fs';
import path from 'node:path';
import {
  MAX_ACCOUNTS,
  MAX_LABEL_LENGTH,
  MIN_SECRET_BYTES,
  VAULT_FILE
} from './config.js';
import { checkVerifier, decrypt, deriveKey, encrypt, makeVerifier, newId, newSalt } from './crypto.js';
import { TotpError, decodeBase32, normalizeBase32, normalizeTotpOptions, remainingSeconds, totp } from './totp.js';

export class VaultError extends Error {
  constructor(message, code = 'VAULT_ERROR', status = 400) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
    this.status = status;
  }
}

export class Vault {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.file = path.join(dataDir, VAULT_FILE);
    this.data = null;
  }

  get initialized() {
    return this.data !== null;
  }

  async load() {
    await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    try {
      const raw = await fs.readFile(this.file, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed.version !== 1 || !parsed.kdf || !parsed.verifier || !Array.isArray(parsed.accounts)) {
        throw new VaultError('vault 结构无法识别', 'CORRUPT', 500);
      }
      this.data = parsed;
    } catch (err) {
      if (err.code === 'ENOENT') {
        this.data = null;
        return;
      }
      if (err instanceof VaultError) throw err;
      throw new VaultError(`vault 读取失败：${err.message}`, 'CORRUPT', 500);
    }
    await this.#hardenPermissions();
  }

  async #hardenPermissions() {
    try {
      await fs.chmod(this.dataDir, 0o700);
      await fs.chmod(this.file, 0o600);
    } catch {
      // 权限收紧失败不阻断服务（可能是非属主场景），但不应静默影响功能
    }
  }

  /**
   * 原子写：写临时文件 → fsync → rename。
   * 进程在写入中途被 kill 时，vault.json 要么是旧版本要么是新版本，不会是半截文件。
   */
  async save() {
    await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.tmp-${process.pid}-${Date.now()}`;
    const payload = JSON.stringify(this.data, null, 2);
    const handle = await fs.open(tmp, 'w', 0o600);
    try {
      await handle.writeFile(payload, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fs.rename(tmp, this.file);
    await this.#hardenPermissions();
  }

  /** 首次初始化：派生密钥、写 verifier、落盘。返回主密钥供调用方建立会话。 */
  async initialize(password) {
    if (this.data !== null) throw new VaultError('已经初始化过了', 'ALREADY_INITIALIZED', 409);
    const salt = newSalt();
    const key = await deriveKey(password, salt);
    this.data = {
      version: 1,
      kdf: { salt: salt.toString('base64'), N: 32768, r: 8, p: 1, keylen: 32 },
      verifier: makeVerifier(key),
      accounts: []
    };
    await this.save();
    return key;
  }

  /** 校验主密码，正确则返回主密钥，否则抛 VaultError(401)。 */
  async unlock(password) {
    if (this.data === null) throw new VaultError('尚未初始化', 'NOT_INITIALIZED', 409);
    const salt = Buffer.from(this.data.kdf.salt, 'base64');
    const key = await deriveKey(password, salt, { ...this.data.kdf, maxmem: 64 * 1024 * 1024 });
    if (!checkVerifier(key, this.data.verifier)) {
      throw new VaultError('主密码错误', 'BAD_PASSWORD', 401);
    }
    return key;
  }

  #findIndex(id) {
    const idx = this.data.accounts.findIndex((a) => a.id === id);
    if (idx === -1) throw new VaultError('条目不存在', 'NOT_FOUND', 404);
    return idx;
  }

  #requireUnlocked(key) {
    if (this.data === null) throw new VaultError('尚未初始化', 'NOT_INITIALIZED', 409);
    if (!key) throw new VaultError('未解锁', 'LOCKED', 401);
  }

  #decryptSecret(entry, key) {
    return decrypt(key, entry.secret);
  }

  /** 新增条目。secret 为 base32 明文，校验通过后加密入库。 */
  async addAccount(key, input) {
    this.#requireUnlocked(key);
    if (this.data.accounts.length >= MAX_ACCOUNTS) {
      throw new VaultError(`条目数量已达上限（${MAX_ACCOUNTS}）`, 'LIMIT', 400);
    }

    const label = normalizeLabel(input.label);
    if (!label) throw new VaultError('名称不能为空', 'BAD_LABEL', 400);

    let secretBuf;
    try {
      secretBuf = decodeBase32(input.secret);
    } catch (err) {
      throw new VaultError(err.message, 'BAD_SECRET', 400);
    }
    if (secretBuf.length < MIN_SECRET_BYTES) {
      // 用字符数表述：用户看到的是 base32 字符，字节数需要换算，容易造成困惑
      const minChars = Math.ceil((MIN_SECRET_BYTES * 8) / 5);
      throw new VaultError(
        `密钥太短：至少需要 ${minChars} 个字符（当前 ${normalizeBase32(input.secret).length} 个）`,
        'BAD_SECRET',
        400
      );
    }

    let options;
    try {
      options = normalizeTotpOptions(input);
    } catch (err) {
      throw new VaultError(err.message, 'BAD_OPTIONS', 400);
    }

    const entry = {
      id: newId(),
      label,
      issuer: normalizeLabel(input.issuer) || '',
      account: normalizeLabel(input.account) || '',
      secret: encrypt(key, secretBuf),
      ...options
    };
    this.data.accounts.push(entry);
    await this.save();
    return entry.id;
  }

  /** 修改条目的展示字段（不允许改密钥：换密钥等于重新绑定，直接删了重加更清楚）。 */
  async updateAccount(key, id, patch) {
    this.#requireUnlocked(key);
    const idx = this.#findIndex(id);
    const entry = this.data.accounts[idx];
    if (patch.label !== undefined) {
      const label = normalizeLabel(patch.label);
      if (!label) throw new VaultError('名称不能为空', 'BAD_LABEL', 400);
      entry.label = label;
    }
    if (patch.issuer !== undefined) entry.issuer = normalizeLabel(patch.issuer) || '';
    if (patch.account !== undefined) entry.account = normalizeLabel(patch.account) || '';
    await this.save();
    return entry.id;
  }

  async removeAccount(key, id) {
    this.#requireUnlocked(key);
    const idx = this.#findIndex(id);
    this.data.accounts.splice(idx, 1);
    await this.save();
  }

  /**
   * 生成前端要显示的视图。密钥在此解密后立刻用于算码，**不进入返回值**。
   * 单个条目解密失败不影响其它条目 —— 该条目标记 unavailable。
   */
  view(key, nowMs) {
    if (this.data === null) return { accounts: [], now: nowMs };
    if (!key) throw new VaultError('未解锁', 'LOCKED', 401);

    const accounts = this.data.accounts.map((entry) => {
      const base = {
        id: entry.id,
        label: entry.label,
        issuer: entry.issuer,
        account: entry.account,
        digits: entry.digits,
        period: entry.period,
        algorithm: entry.algorithm
      };
      try {
        const secret = this.#decryptSecret(entry, key);
        return {
          ...base,
          code: totp(secret, nowMs, entry),
          remaining: remainingSeconds(nowMs, entry.period),
          unavailable: false
        };
      } catch {
        return { ...base, code: null, remaining: 0, unavailable: true };
      }
    });
    return { accounts, now: nowMs };
  }
}

function normalizeLabel(value) {
  if (value === undefined || value === null) return '';
  return String(value).trim().slice(0, MAX_LABEL_LENGTH);
}

export { TotpError };
