// 入口：只监听回环，唯一入口是 cloudflared 隧道。

import { HOST, PORT, SESSION_FLUSH_INTERVAL_MS } from './config.js';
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

// 续期信息（lastSeenAt）不必每次请求都写盘：定时刷一次即可。
// unref 避免这个定时器阻止进程退出；崩溃时最多丢失一个周期的续期，对 30 天空闲窗口无影响。
const flushTimer = setInterval(() => {
  app.sessions.persist().catch(() => {});
}, SESSION_FLUSH_INTERVAL_MS);
flushTimer.unref();

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    clearInterval(flushTimer);
    // 退出前落盘一次：部署重启（restart.sh 发 SIGTERM）不应让用户重新输密码
    const finish = () => process.exit(0);
    app.sessions
      .persist()
      .catch(() => {})
      .then(() => {
        server.close(finish);
        // 兜底：连接迟迟不断开时强制退出，避免 restart.sh 卡住
        setTimeout(finish, 3000).unref();
      });
  });
}
