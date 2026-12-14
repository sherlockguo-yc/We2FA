# We2FA — 自建 TOTP 二次验证服务

> 状态：已实现（2026-12-11）
> 实现现状见：docs/功能规格/we2fa.md

---

## 0. 背景与目标

GitHub 登录时常要求输入 2FA 验证码。商业验证器 App 普遍收费，因此自建一个免费、自用、密钥完全可控的 TOTP 服务。

**一句话场景**：我在 Mac 或手机上登录 GitHub 被要求输入 2FA 码时，打开 `<your-domain>`，输入主密码解锁（会话未过期时免输），看到 GitHub 条目的 6 位码和倒计时，点一下复制，粘贴到 GitHub 完成登录。

### 非目标

- 不做多用户/注册体系：单用户单主密码，自用
- 不做账号密码的「云同步」：密钥只存在于 <your-server> 一处，不复制到第二台机器（复制等于扩大暴露面）
- 不做扫码录入：GitHub 同时提供 base32 setup key，粘贴比扫码更可靠（手机扫码需要摄像头权限与二维码图像，跨设备反而麻烦）
- 不做导出 API：vault 文件本身已是主密码加密的密文，备份 = 拷贝 `data/vault.json`，不需要额外导出通道（导出接口是密钥外泄面）

---

## 1. 数据流

### 1.1 存储层

<your-server> 上 `~/we2fa/data/vault.json`（权限 `600`，`data/` 权限 `700`）。**本文件是密文，丢到任何地方都不泄密。**

```json
{
  "version": 1,
  "kdf": { "salt": "<base64>", "N": 32768, "r": 8, "p": 1, "keylen": 32 },
  "verifier": { "iv": "<base64>", "ct": "<base64>", "tag": "<base64>" },
  "accounts": [
    {
      "id": "<uuid>",
      "label": "GitHub",
      "issuer": "GitHub",
      "account": "<your-github-org>",
      "secret": { "iv": "<base64>", "ct": "<base64>", "tag": "<base64>" },
      "digits": 6,
      "period": 30,
      "algorithm": "SHA1"
    }
  ]
}
```

- `verifier`：`AES-256-GCM(派生密钥, "we2fa-vault-v1")`。登录时解密成功即证明主密码正确，**不单独存密码哈希**。
- `secret`：base32 TOTP 密钥的 AES-256-GCM 密文。每个条目独立随机 IV。
- 写入方式：写临时文件 + `fsync` + `rename` 原子替换，避免进程被 kill 时留下半截文件。

### 1.2 密钥派生

```
主密码 ──scrypt(salt, N=32768, r=8, p=1, keylen=32)──> 32 字节主密钥
主密钥 ──AES-256-GCM──> 解密 verifier / 各条目 secret
```

主密钥存在于「已解锁」状态的会话里；会话**落盘**（`data/sessions.json`，主密钥经 `data/session-key` 包裹），因此部署重启不会打断已登录用户。**主密码本身永不落盘、永不进日志。**

落盘的代价必须写明：同时读到 `session-key` 与 `sessions.json` 的人，可以在不知道主密码的情况下解开 vault。磁盘失窃的代价因此从「拿到密文」扩大到「拿到明文」。这是为「不必频繁输密码」做的显式取舍；删掉这两个文件即可退回「重启即锁定」的旧模型。

### 1.3 请求链路

```
浏览器 ──HTTPS──> <反向隧道边缘> ──隧道──> <your-server> 的隧道客户端 ──> 127.0.0.1:<your-port> (We2FA)
```

- 服务只 `listen(<your-port>, '127.0.0.1')`，**不监听 0.0.0.0** → 唯一入口是隧道，局域网内其它设备无法直连。
- 浏览器到 Cloudflare 边缘是 HTTPS；隧道客户端到本机回环不经公网。无明文跨网段传输。
- 真实客户端 IP 取 `<tunnel-client-ip-header>`（隧道客户端注入）。因为只监听回环，该头可信。

### 1.4 API

| 方法 | 路径 | 鉴权 | 用途 |
|---|---|---|---|
| `GET` | `/` `/app.js` `/style.css` | 无 | 页面骨架与静态资源（不含任何数据） |
| `GET` | `/api/state` | 无 | `{ "initialized": bool, "unlocked": bool }`，决定显示初始化/登录/主界面 |
| `POST` | `/api/init` | 无（仅 vault 不存在时可用） | `{ password }` 首次设置主密码，创建空 vault |
| `POST` | `/api/login` | 无（受限速） | `{ password }` 解锁，签发会话 Cookie |
| `POST` | `/api/logout` | 会话 | 锁定，销毁会话 |
| `GET` | `/api/accounts` | 会话 | 条目列表 + **服务端算好的当前码** + `now`/`remaining`/`period` |
| `POST` | `/api/accounts` | 会话 | `{ label, secret, issuer?, account?, digits?, period?, algorithm? }` 新增 |
| `PATCH` | `/api/accounts/:id` | 会话 | 改 `label` / `issuer` / `account`（不改密钥） |
| `DELETE` | `/api/accounts/:id` | 会话 | 删除条目 |

**密钥永不离开服务端**：`/api/accounts` 只返回算好的 6 位码与剩余秒数，不返回 secret 也不返回密文。服务端算码而不是把密钥发到浏览器算，是为了避免浏览器 DevTools / 缓存 / 内存残留持有密钥。

### 1.5 空值与异常

| 情况 | 表现 |
|---|---|
| vault 不存在 | 显示「初始化」界面，提示设置主密码 |
| 会话过期 | `/api/accounts` 返回 401 → 前端切回解锁界面（条目与码全部从 DOM 清空） |
| 主密码错误 | 401 + 剩余尝试次数提示；不区分「密码错」与「vault 损坏」以外的任何细节 |
| 码算不出（密钥损坏） | 该条目显示「密钥不可用」，其余条目正常 |
| 新增时 secret 非法 | 400 + 明确原因（不是合法 base32 / 位数不足） |
| 网络失败 | 前端保留上一次列表并显示「连接失败，点击重试」，不清空界面 |

---

## 2. 状态机

### 2.1 服务端

```
[未初始化] --POST /api/init--> [已初始化·锁定]
[已初始化·锁定] --POST /api/login 成功--> [已初始化·解锁]
[已初始化·解锁] --POST /api/logout--> [已初始化·锁定]
[已初始化·解锁] --空闲超时 / 绝对超时--> [已初始化·锁定]
[已初始化·锁定] --登录失败超限--> [锁定·限速中] --冷却到期--> [已初始化·锁定]
```

- 会话数据在内存（`Map<idHash, { key, createdAt, lastSeenAt }>`）并**落盘**到 `data/sessions.json`：
  主密钥用本机随机包装密钥 `data/session-key` 做 AES-256-GCM 包裹，磁盘上只存会话 id 的 SHA-256。
  部署重启、进程崩溃后旧 Cookie 依然有效；读盘时用 verifier 复核密钥，vault 被重新初始化后旧会话作废并丢弃。
- 空闲超时 30 天，绝对超时 90 天；Cookie 带 `Max-Age=30 天` 并在每次已认证请求时续期，关浏览器/杀后台不掉登录。
- 登录与登出立即写盘（登出必须立刻生效，不能等定时刷盘），续期信息每 5 分钟刷盘一次，SIGTERM 退出前再刷一次。
- 会话上限 20 条，超限时淘汰最久未活动的会话。
- 限速状态**落盘**（`data/auth-state.json`），避免「重启服务即重置暴力破解计数」。

### 2.2 前端

```
[加载中] --/api/state--> [初始化] | [解锁] | [主界面]
[解锁] --登录成功--> [主界面]
[主界面] --401--> [解锁]（清空 DOM 中的码）
[主界面] --点「锁定」--> [解锁]
[主界面] --点「添加」--> [新增表单展开]（主界面保持，不跳转）
```

### 2.3 并发

- 登录按钮提交后立即禁用，直到响应返回，避免双击连发两个登录请求（后者会被限速计数）。
- 删除条目用**内联两步确认**（点「删除」→ 按钮变「确认删除？」→ 再点才执行），不用浏览器原生 `confirm()`。删除是破坏性操作，但作用域只有单个条目，两步确认足够。
- 多个标签页同时打开：会话 Cookie 共享，无需特殊处理；一个标签页登出后其它标签页下次请求收到 401 自动切回解锁界面。

---

## 3. 影响面

全新项目，无既有模块受影响。触及的外部系统：

| 外部系统 | 变更 | 风险 | 回滚 |
|---|---|---|---|
| <your-server> `<deploy-projects-conf>` | 新增 1 行 `we2fa` | 低 | 删掉该行（必须先删，否则 cron 反复重试） |
| <your-server> `~/we2fa/` | 新目录 | 低 | `rm -rf ~/we2fa ~/we2fa-deps` |
| DNS | 新增 `<your-domain>` → 隧道 | 中（公网暴露面） | Dashboard 删记录 |
| 隧道 ingress | 新增 1 条 `<your-domain> → <your-server> 的 <your-port>` | 中（公网暴露面） | `<ingress-script> del <your-domain>` |
| <your-server> 部署用 token | 仓库白名单加 `We2FA` | 低 | Dashboard 移除 |
| GitHub `<your-github-org>/We2FA` | 新仓库 | 低 | 删仓库 |

**端口 <your-port> 已实测空闲**（`ss -lntp` 无监听）。

---

## 4. 边界与失败

### 4.1 输入边界

| 输入 | 处理 |
|---|---|
| 主密码过短 | 初始化时要求 ≥ 12 字符，前端 + 服务端双重校验 |
| secret 带空格/连字符/小写 | 归一化：去空白、去 `-`、转大写、补 `=` 到 4 的倍数 |
| secret 不是合法 base32 | 400 拒绝，不入库 |
| secret 长度 < 16 字节 | 400 拒绝（过短的密钥不安全） |
| `digits` / `period` / `algorithm` 非法 | 回落到 6 / 30 / SHA1，或越界则 400 |
| `label` 超长 | 截断到 64 字符 |
| 单条 label 重复 | 允许（同一服务多个账号），界面按 label 分组显示 |
| 请求体过大 | 限制 16 KB，超出直接 413（防内存打爆） |

### 4.2 时钟

TOTP 强依赖服务端时钟。<your-server> chrony 已同步（实测 `System time: 0.000051101 seconds fast of NTP time`），满足要求。

**但这是单点**：<your-server> 断网且时钟漂移超过 ±30 秒 → 算出的码 GitHub 不认。
- 降级表现：前端「添加条目」时展示当前服务端时间；主界面顶部在服务端时间与浏览器时间差 > 20 秒时显示黄色提示「服务器时钟可能不准」。
- 兜底：GitHub recovery codes（离线保存）。

### 4.3 可用性

这是本项目**最大的固有风险**：<your-server> 宕机 / 隧道断开 / 部署卡住 → 取不到码 → GitHub 登录被挡在门外。缓解措施（不消除）：

1. **GitHub recovery codes 离线保存**（纸质或密码管理器）。这是唯一可靠的退路，与本服务是否可用无关。
2. 部署链路自愈：cron 每分钟健康检查，端口无响应自动 `restart.sh`。
3. `data/` 与 `.env` 受 `rsync --exclude` 保护，部署不会冲掉 vault。
4. 部署前先本地跑通再推，避免把坏版本推上线（服务本身是登录必需品，故障成本高于普通项目）。

### 4.4 安全失败模式

| 风险 | 缓解 |
|---|---|
| 暴力破解主密码 | scrypt（N=32768，单次 ~100ms 量级）+ 按 IP 指数退避锁定（5 次失败 → 1/5/15/60 分钟）+ 限速状态落盘 |
| 会话劫持 | Cookie `__Host-` 前缀（强制 Secure + Path=/ + 无 Domain）+ `HttpOnly` + `SameSite=Strict` |
| CSRF | `SameSite=Strict` + 所有写操作校验 `Origin` 与 `X-Requested-With` |
| XSS | CSP 禁用内联脚本与外部资源；前端全部用 `textContent` 写入用户数据，不拼 `innerHTML` |
| 点击劫持 | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` |
| 缓存残留验证码 | 所有 API 响应 `Cache-Control: no-store` |
| 密钥进日志 | 日志只记 method/path/status/耗时，**不记请求体、不记响应体、不记任何 header** |
| 磁盘泄露 | vault 密文 + `data/` 700 + 文件 600；主密码不落盘。**但会话落盘后**，同时拿到 `session-key` 与 `sessions.json` 即可解开 vault —— 这是换取「不必频繁输密码」的显式代价 |
| 依赖投毒 | **运行时零第三方依赖**，只用 Node 内置 `crypto` / `http` / `fs` |

### 4.5 忘记主密码

**不可恢复**——这是「主密码派生密钥」方案的必然代价。vault 密文没有第二个解密途径。后果与处置：

- 只能删掉 `data/vault.json` 重新初始化（丢掉全部 TOTP 密钥）
- 然后用 GitHub recovery codes 登录 GitHub，重新走 2FA 绑定流程

必须在初始化界面明确告知用户这一点。

---

## 5. 备选方案

### 5.1 鉴权模型

| 方案 | 取舍 |
|---|---|
| **应用层主密码（选定）** | 不依赖外部服务，现在就能跑；主密码是唯一屏障，因此必须配 scrypt + 限速 + 安全 Cookie |
| Cloudflare Access 外层 | 多一层防御，但策略要在 Dashboard 手动配（API Token 无 Access 权限），且需要选一个**不依赖 GitHub** 的身份源（否则循环锁死：取 GitHub 的码要先过 GitHub 登录） |
| 仅 Cloudflare Access | 配错策略即裸奔，且应用层零防护 |

选定应用层主密码。Cloudflare Access 可作为**后续追加的外层**，不影响本方案（届时只多一条路由策略）。

### 5.2 密钥存储

| 方案 | 取舍 |
|---|---|
| **主密码派生密钥（选定）** | 拿到磁盘也解不开；代价是重启后需重新登录，且忘记主密码不可恢复 |
| `.env` 随机主密钥 | 服务自愈后无需人工介入；但拿到 <your-server> 磁盘 = 拿到全部 TOTP 密钥 |

选定主密码派生。对一个「GitHub 账号钥匙」级别的东西，宁可牺牲一点可用性换磁盘泄露的防护。

### 5.3 仓库可见性

实测事实：

| 事实 | 结果 |
|---|---|
| <your-server> token 读私有仓库（`<other-private-repo>`） | HTTP 200 → 版本查询正常 |
| 未鉴权访问私有仓库 Release 产物 | **HTTP 404** → deploy-agent 的 GitHub 兜底通道对 private 失效 |
| R2 门卫 Worker | 只校验 owner / 分支 / 事件 / 仓库名，**不区分 public 与 private** → OIDC 上传对 private 可用 |
| <your-server> `<artifact-base-config>` | `https://<your-artifact-cdn>` → R2 通道已启用 |

结论：private 可部署，但**只剩 R2 一条下载通道**，且需要额外两个动作：
1. <your-server> 的 部署用 token 是仓库白名单制，必须手动把 `We2FA` 加进去，否则 deploy-agent 查不到版本、永远不部署
2. CI 必须**验证 R2 产物确实存在**，上传失败要 fail job（共享 Action 恒返回 0，不验证会静默回退到必然 404 的 GitHub 通道）

附带约束：R2 生命周期 7 天，7 天后想回滚旧版本会失败（GitHub 兜底对 private 不可用）。

public 则与现有 7 个项目完全一致（R2 → 镜像 → 直连三层兜底），代价是鉴权实现公开可读。

**建议 private**：这是握着 GitHub 账号钥匙的服务，源码保密换来的是「攻击者无法离线研究鉴权实现」，值得用一条兜底通道去换；R2 通道在现有 7 个项目上已长期稳定。**待用户确认。**

### 5.4 技术栈

Node 20（<your-server> 实测 v20.18.0）+ 零第三方依赖 + 无构建步骤（前端原生 JS/CSS，无打包）。

- 不引入 Web 框架：只有一个路由表和几个 JSON 接口，`node:http` 足够，引入框架只是增加依赖面
- 不引入 ORM / 数据库：数据量是「几十个条目」，单个 JSON 文件足够，且便于整体备份
- 不引入前端框架：页面只有一个列表 + 两个表单，原生 DOM 足够

---

## 6. 验收标准

1. **首次可用**：打开 `https://<your-domain>` → 看到「设置主密码」→ 输入 12 位以上密码 → 进入主界面（空态提示「还没有条目」）→ 粘贴 GitHub 给的 setup key 并填 label → 条目出现在列表并显示 6 位码 → **把该码填进 GitHub 的绑定确认框，绑定成功**。
2. **取码流程**：退出 GitHub 登录 → GitHub 要求 2FA → 打开页面 → 若已锁定则输入主密码 → 看到 GitHub 条目的 6 位码与倒计时 → 点击码 → 粘贴到 GitHub → **登录成功**。
3. **手机可用**：手机浏览器打开同一地址，完成同样的取码流程并成功登录 GitHub。
4. **锁定与失效**：点「锁定」→ 回到解锁界面且页面上不再显示任何码；手动请求 `/api/accounts` 返回 401；未登录时访问页面不显示任何条目信息。
5. **限速生效**：连续输错主密码 5 次 → 出现冷却提示，继续尝试被拒绝；冷却期间即使密码正确也拒绝；重启服务后冷却仍生效。
6. **重启不掉登录**：在 <your-server> 上 kill 掉服务进程 → cron 1 分钟内自动拉起 → 刷新页面**不需要**重新输入主密码，条目与码照常可用；点「锁定」后再重启，旧 Cookie 仍然无效。
7. **密文落盘**：`cat ~/we2fa/data/vault.json` 中看不到任何明文 TOTP 密钥与主密码；日志文件中搜不到主密码、密钥、验证码。
8. **部署不丢数据**：改一行文案 → push → 自动部署完成 → 条目与主密码照常可用。

---

## 7. 实施要点（供编码参考，非验收项）

- `restart.sh` 遵循现有 fork 安全规范：`exec 9>LOCK; flock 9`，拉起常驻进程时加 `9>&-`，避免子进程继承 fd 9 永久持锁
- 零依赖 → 无需 `npm ci`、无需 deps 目录，`restart.sh` 只需 kill 旧进程 + 启动 node
- 产物校验：包内 `.version` 必须等于 tag（deploy-agent 会比对）
- 远端操作遵循「远端操作与公网暴露面规范」：脚本整体传送（`ssh <your-server> 'bash -s' < script`），本机命令行不出现 CF API URL / token / ingress 字段名；路由中的端口显式写作「<your-server> 上的 <your-port>」
- 新增公网路由前先确认 <your-server> 上服务已监听且 HTTP 200（`<ingress-script> add` 默认拒绝指向无监听端口的路由，天然满足）
- TOTP 实现必须用 RFC 6238 官方测试向量验证，并用独立实现（Python）交叉核对若干时间点的输出

---

## 8. 决策记录

| 日期 | 决策 | 理由 |
|---|---|---|
| 2026-12-11 | 形态定为 <your-server> 上的 Web 服务，Mac + 手机都能开 | 用户选择 |
| 2026-12-11 | 鉴权用应用层主密码，不用 Cloudflare Access | 用户选择；不依赖外部服务、无循环锁死风险 |
| 2026-12-11 | 密钥存储用主密码派生 AES-256-GCM 密钥 | 用户选择；磁盘泄露防护优先于重启后免登录 |
| 2026-12-11 | 端口 <your-port>、域名 `<your-domain>` | <your-port> 实测空闲；域名沿用现有命名体系 |
| 2026-12-11 | 只监听 127.0.0.1 | 唯一入口为隧道，局域网无法直连 |
| 2026-12-11 | 运行时零第三方依赖 | 缩小依赖面与部署复杂度（无需 npm ci） |
| 2026-12-11 | 仓库可见性建议 private，待用户确认 | 见 5.3 实测事实与取舍 |
| 2026-12-11 | 仓库设为 private（用户确认） | R2 为唯一下载通道，CI 显式验证 R2 产物存在；实测 部署用 token 覆盖全部仓库，无需额外加白名单 |
| 2026-12-11 | 新增初始化令牌机制（追加） | 服务公网可达后，若首次初始化不设门，第一个访问者可抢先设定主密码占住 vault。令牌写在 `data/init-token`（600），初始化成功后删除 |
| 2026-12-11 | 端口 <your-port> 部署确认、域名已上线 | <your-server> 监听 `127.0.0.1:<your-port>`，`<your-domain>` 经隧道可达，HTTPS + 安全头齐全 |
