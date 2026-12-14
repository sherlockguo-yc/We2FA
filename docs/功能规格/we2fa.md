# We2FA 功能规格

> 活文档：描述当前实现现状。修改功能前必读；实现变化必须同步更新本文档。
> 决策历史与方案对比见 `docs/requirements/we2fa.md`。

## 运行时形态

- Node 20，**零第三方依赖**（只用 `node:crypto` / `node:http` / `node:fs`），无 `package-lock.json`，无 `node_modules`
- 部署在 <your-server> 的 `~/<deploy-dir>`，监听 `127.0.0.1:<your-port>`，唯一入口是 反向隧道
- 公网域名 `https://<your-domain>`（边缘终止 TLS，回源走隧道）

## 文件结构

| 文件 | 职责 |
|---|---|
| `server/config.js` | 全部常量：端口、KDF 参数、会话时长、限速阶梯、TOTP 允许值 |
| `server/totp.js` | base32 编解码（RFC 4648）、HOTP（RFC 4226）、TOTP（RFC 6238） |
| `server/crypto.js` | scrypt 密钥派生、AES-256-GCM 加解密、verifier、并发上限 |
| `server/vault.js` | vault 读写、条目 CRUD、原子落盘、生成前端视图 |
| `server/session.js` | 会话：内存 Map + 落盘（创建 / 续期 / 销毁 / 过期清理 / 读盘恢复） |
| `server/ratelimit.js` | 按 IP 的登录限速，状态落盘 |
| `server/app.js` | HTTP 路由、Cookie、CSRF 校验、安全响应头 |
| `server/index.js` | 入口：初始化、启动监听、打印初始化令牌、优雅退出 |
| `public/` | `index.html` / `app.js` / `style.css`，无构建步骤，无内联脚本 |
| `scripts/restart-server.sh` | <your-server> 重启脚本，随产物分发为 `restart.sh` |

## 数据落盘

`~/<deploy-dir>/data/`（权限 700）：

| 文件 | 内容 | 权限 |
|---|---|---|
| `vault.json` | KDF 参数、verifier、条目列表（密钥为密文） | 600 |
| `auth-state.json` | 各 IP 的失败次数与锁定到期时间 | 600 |
| `sessions.json` | 落盘会话：会话 id 的 SHA-256 + 包装后的主密钥 + 时间戳 | 600 |
| `session-key` | 32 字节随机包装密钥（base64），用于加密 `sessions.json` 中的主密钥 | 600 |
| `init-token` | 首次初始化令牌，初始化成功后删除 | 600 |

vault 结构：

```json
{
  "version": 1,
  "kdf": { "salt": "<base64>", "N": 32768, "r": 8, "p": 1, "keylen": 32 },
  "verifier": { "iv": "...", "ct": "...", "tag": "..." },
  "accounts": [
    { "id": "<32 hex>", "label": "GitHub", "issuer": "", "account": "",
      "secret": { "iv": "...", "ct": "...", "tag": "..." },
      "digits": 6, "period": 30, "algorithm": "SHA1" }
  ]
}
```

- 写入方式：写临时文件 → `fsync` → `rename`，保证原子替换
- `verifier` 是 `AES-256-GCM(主密钥, "we2fa-vault-v1")`，登录时能解开即证明主密码正确

## 密钥链路

```
主密码 --NFKC 归一化--> scrypt(salt, N=32768, r=8, p=1, keylen=32) --> 32 字节主密钥
主密钥 --> AES-256-GCM --> 解密 verifier / 各条目 secret
主密钥 --> HMAC-SHA1(secret, counter) --> 6 位码
```

- 主密钥存在于会话对象中；**会话落盘**（`data/sessions.json`），部署重启不再打断已登录用户
- 落盘方式：主密钥用 `data/session-key` 这把本机随机包装密钥做 AES-256-GCM 包裹后写入；
  磁盘上只存会话 id 的 SHA-256，不存 Cookie 原值
- 安全边界：能同时读到 `session-key` 与 `sessions.json` 的人，可以在不知道主密码的情况下解开 vault。
  这是为便利性做的显式取舍 —— 磁盘失窃的代价从「拿到密文」扩大到「拿到明文」
- 恢复会话时用 verifier 复核密钥：vault 被重新初始化后，旧会话的密钥作废并被丢弃
- 主密码经 NFKC 归一化后再派生，避免 macOS / iOS 的 Unicode 组合形式差异导致同一密码派生不出同一密钥
- scrypt 并发上限 2（单次约 32MiB），超限直接返回 503 而不是排队

## API

| 方法 | 路径 | 鉴权 | 响应 |
|---|---|---|---|
| `GET` | `/` `/app.js` `/style.css` | 无 | 静态资源 |
| `GET` | `/api/state` | 无 | `{ initialized, unlocked, now }` |
| `POST` | `/api/init` | 初始化令牌 | `{ ok }`，签发会话 Cookie |
| `POST` | `/api/login` | 限速 | `{ ok }` 签发 Cookie；401 / 429 |
| `POST` | `/api/logout` | 会话 | `{ ok }`，清除 Cookie |
| `GET` | `/api/accounts` | 会话 | `{ accounts: [{ id, label, issuer, account, digits, period, algorithm, code, remaining, unavailable }], now }` |
| `POST` | `/api/accounts` | 会话 | `{ id, ...视图 }`，201 |
| `PATCH` | `/api/accounts/:id` | 会话 | `{ id }`，仅改 label / issuer / account |
| `DELETE` | `/api/accounts/:id` | 会话 | `{ ok }` |

**密钥永不离开服务端**：`/api/accounts` 只返回算好的码与剩余秒数。单条解密失败标记 `unavailable: true`，不影响其它条目。

## 安全机制

| 机制 | 实现 |
|---|---|
| 密码校验 | scrypt + AES-GCM verifier（无独立密码哈希） |
| 会话 Cookie | `__Host-we2fa_sid`；`HttpOnly` + `Secure` + `SameSite=Strict` + `Path=/` + `Max-Age=30 天`，无 Domain；已认证请求会重发 Cookie 续期 |
| 会话时长 | 空闲 30 天，绝对 90 天 |
| 会话持久化 | 落盘 `data/sessions.json`（主密钥经 `data/session-key` 包裹）；登录/登出立即写盘，续期信息每 5 分钟刷盘，SIGTERM 退出前再刷一次；上限 20 条，超限淘汰最久未活动者 |
| CSRF | `SameSite=Strict` + 写操作要求 `X-Requested-With: we2fa` + 校验 Origin 与 Host 一致 |
| CSP | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'` |
| 其它响应头 | `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store` |
| 登录限速 | 失败 5/7/10/15 次 → 锁定 60/300/900/3600 秒；状态落盘，重启不重置；按 IP 记录，上限 1000 条 |
| 客户端 IP | `<tunnel-client-ip-header>`（只监听回环，该头可信） |
| 请求体上限 | 16 KB，超限返回 413 |
| 日志 | 仅 method / path / status / 耗时；不记请求体、响应体、任何 header |

## 前端

四个视图：`加载中` / `初始化` / `解锁` / `主界面`，由 `/api/state` 决定。

- 所有用户数据用 `textContent` 写入，不拼 `innerHTML`
- 倒计时由前端按服务端时间戳推算（每 250ms），跨周期时重新拉取；标签页切回前台时立即刷新
- 时钟偏差超过 20 秒显示提示条
- 删除用两步确认（第一次点击进入待确认态）
- 锁定时清空 DOM 中的所有码
- 样式全部走 CSS 变量，支持深浅色；`[hidden] { display: none !important }` 兜底

## 部署链路

```
git push main → GitHub Actions（测试 → 打包 → Release → R2 上传 → 验证 R2 产物 → webhook）
              → <your-server> deploy-agent（下载 → 校验 .version → rsync → restart.sh）
```

- 仓库为 **private**，R2 是唯一产物下载通道（deploy-agent 下载不带鉴权，私有仓库 Release 返回 404）
- CI 用共享 Action `<your-github-org>/deploy-tools/r2-upload@v1`（GitHub OIDC，零 Secret）
- CI 显式验证 R2 产物存在（带随机查询串防 Cloudflare 缓存 404），不存在则 fail job
- 产物不含 `data/` 与 `.env`（`rsync --exclude` 保护）
- `restart.sh` 用 `flock` 串行化，启动命令带 `9>&-` 避免子进程继承锁

## 测试

`npm test`（Node 20 与 24 均通过），共 95 项：

| 文件 | 覆盖 |
|---|---|
| `tests/totp.test.js` | RFC 6238 三算法六时间点、RFC 4226 HOTP、base32 归一化与非法输入、参数校验、周期边界 |
| `tests/crypto.test.js` | 派生确定性、salt/密码差异、加解密往返、IV 唯一性、篡改检测、verifier、NFKC、并发上限 |
| `tests/vault.test.js` | 密文落盘、密钥不出返回值、CRUD、损坏隔离、权限、原子写、参数校验 |
| `tests/session.test.js` | 续期、空闲超时、绝对超时、sweep、落盘往返、损坏文件、包装密钥轮换、上限淘汰、prune |
| `tests/ratelimit.test.js` | 阈值、阶梯退避、落盘、IP 隔离、条目上限、损坏回退 |
| `tests/http.test.js` | 安全头、404、初始化令牌、登录限速、重启后会话保留、登出后重启不复活、Cookie 续期、CSRF、CRUD、413、日志不泄漏 |

TOTP 实现另用 Python 独立实现交叉核对过（RFC 6238 全部向量一致）。
