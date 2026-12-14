# We2FA

自建 TOTP 二次验证服务，部署在自己的服务器上，Mac 与手机通过浏览器取码。零第三方依赖，只用 Node 内置模块。

> 本仓库是公开的，因此**不含任何真实的域名、主机名、端口与部署拓扑细节**。
> 文档中一律使用占位符：`<your-domain>`、`<your-server>`、`<your-port>`。
> 部署前请按下文「部署配置」把它们替换成你自己的值。

## 用法

1. 打开 `https://<your-domain>`，首次进入「设置主密码」（需要初始化令牌，见下）
2. 在 GitHub 开启 2FA → 复制它显示的 base32 setup key
3. 页面里点「添加」，粘贴 setup key，填个名称
4. 把页面显示的 6 位码填回 GitHub 的确认框，完成绑定

之后每次 GitHub 要 2FA，打开页面复制码即可。30 天内不操作才需要重新输入主密码；部署重启、关浏览器、手机杀后台都不会掉登录。

## 初始化令牌

服务在公网可达，所以首次初始化需要令牌，防止第一个访问者抢先占住 vault：

```bash
ssh <your-server> 'cat ~/we2fa/data/init-token'
```

令牌在初始化成功后自动删除。

## 安全模型

- **主密码永不落盘**：scrypt 派生出的密钥不会以明文出现在磁盘上，主密码本身更不会
- **会话落盘**：派生密钥用一把本机随机包装密钥（`data/session-key`，600）做 AES-256-GCM 包裹后写入 `data/sessions.json`；磁盘上只存会话 id 的 SHA-256，不存 Cookie 原值。因此部署重启、关浏览器都不会掉登录
- **磁盘失窃的边界**：同时拿到 `session-key` 与 `sessions.json` 的人可以在不知道主密码的情况下解开 vault。这是为便利性做的显式取舍 —— 换取的是不必频繁输密码。只想保留密文强度的话，删除这两个文件即可退回「重启即锁定」
- **TOTP 密钥密文存储**：AES-256-GCM，密钥由主密码派生
- **主密码无法找回**：忘记它 = vault 不可恢复，只能删掉重来。**务必离线保存各服务的恢复码**
- **只监听 127.0.0.1**：唯一入口是反向隧道，局域网无法直连
- **登录限速**：失败 5 次锁定 1 分钟，阶梯式退避至 60 分钟；限速状态落盘，重启服务不重置
- **密钥不发给浏览器**：服务端算好码再返回，页面只拿到 6 位数字和剩余秒数
- **会话寿命**：空闲 30 天、绝对 90 天；页面上有「锁定」按钮可随时手动锁定

备份只需拷贝 `~/we2fa/data/vault.json` —— 它是密文，放哪都不泄密。

## 部署配置

以下几处需要替换成你自己的值：

| 文件 | 位置 | 说明 |
|---|---|---|
| `server/config.js` | `PORT` | 服务监听端口 |
| `scripts/restart-server.sh` | `PORT`、`DIR` | 端口与部署目录 |
| `.github/workflows/deploy.yml` | `Verify R2 artifact` 的 `url` | 你的产物 CDN 域名 |
| `.github/workflows/deploy.yml` | `Notify` 的 URL | 你的部署 webhook 地址 |
| `.github/workflows/deploy.yml` | `r2-upload` 的 `uses` | 你的产物上传 Action |

源码注释中保留的主机名仅是历史遗留字样，不影响功能，可按你的主机名调整。

## 开发

```bash
npm test        # 95 项测试
npm start       # 本地跑，默认 127.0.0.1:<your-port>
```

环境变量：`PORT`（默认见 `server/config.js`）、`WE2FA_DATA_DIR`（默认 `data`）。

## 部署

推 `main` 分支 → GitHub Actions 跑测试、打包、上传产物 → webhook 通知服务器 → 部署脚本拉取并重启。

仓库为 **public** 时，产物可从多个通道下载（CDN → 镜像 → GitHub 直连），部署容错最高。
若改为 private，则需保证 CDN 通道可用——部署脚本下载产物时不带鉴权，私有仓库的 Release 资产会返回 404。

部署脚本使用 `flock` 串行化，产物不含 `data/` 与 `.env`，数据跨版本保留。
