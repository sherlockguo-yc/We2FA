// 入口：只监听回环，唯一入口是 cloudflared 隧道。

import { HOST, PORT } from './config.js';
import { createApp } from './app.js';

const { app, server } = createApp({ dataDir: process.env.WE2FA_DATA_DIR || 'data' });

await app.init();

// 尚未初始化时生成一次性初始化令牌，并打印到启动日志。
// 服务在公网可达，不设这道门的话，第一个访问者就能抢先设定主密码并占住 vault。
if (!app.vault.initialized) {
  const token = await app.ensureInitToken();
  console.log('┌──────────────────────────────────────────────┐');
  console.log('│ 尚未初始化。首次访问需要以下初始化令牌：      │');
  console.log(`│ ${token}`);
  console.log('│ 令牌同时写在 data/init-token（权限 600）      │');
  console.log('└──────────────────────────────────────────────┘');
}

server.listen(PORT, HOST, () => {
  console.log(`We2FA 监听 ${HOST}:${PORT}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
    // 兜底：连接迟迟不断开时强制退出，避免 restart.sh 卡住
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
