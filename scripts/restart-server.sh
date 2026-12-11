#!/bin/bash
# We2FA 重启脚本（随 CI 产物分发，部署后位于 <deploy-dir>/restart.sh）
#
# 由 deploy-agent 在解压产物后调用，也会被 cron 健康检查（端口无响应时）调用。
# 退出码有意义：起不来返回 1，让 deploy-agent 判为失败，而不是把"未启动"当成功。
set -uo pipefail

PORT=5177
DIR="$HOME/we2fa"
LOCK_FILE=/tmp/we2fa-restart.lock
LOG=/tmp/we2fa.log

log() { echo "[we2fa] $*"; }

# 同一时刻只允许一个 restart.sh 执行：webhook 部署与 cron 健康检查会并发触发。
# 锁必须在拉起常驻服务时显式关闭（9>&-），否则 node 继承 fd 9 会永久持有锁，
# 之后每次部署都卡死在 flock 上。
exec 9>"$LOCK_FILE"
flock 9

if [ -x /usr/local/bin/node ]; then NODE=/usr/local/bin/node; else NODE="$(command -v node || echo node)"; fi

cd "$DIR" || { log "✗ 目录不存在：$DIR"; exit 1; }

# data/ 受 rsync --exclude 保护，跨版本持久；这里只保证目录存在与权限收紧。
mkdir -p "$DIR/data"
chmod 700 "$DIR/data" 2>/dev/null || true
[ -f "$DIR/data/vault.json" ] && chmod 600 "$DIR/data/vault.json" 2>/dev/null || true

# ── 停旧进程 ─────────────────────────────────────────────────────────
OLD_PID=$(lsof -ti:$PORT 2>/dev/null || true)
if [ -n "$OLD_PID" ]; then
  kill $OLD_PID 2>/dev/null || true
  for _ in $(seq 1 10); do kill -0 $OLD_PID 2>/dev/null || break; sleep 1; done
  kill -0 $OLD_PID 2>/dev/null && kill -9 $OLD_PID 2>/dev/null
  log "已停止旧进程 PID $OLD_PID"
fi

# ── 启动 ─────────────────────────────────────────────────────────────
# 零第三方依赖：不需要 npm ci，也没有 node_modules。
# 9>&- 必须带：否则子进程继承 fd 9 永久持有锁，下一轮部署会永远卡在 flock 上。
nohup env PORT="$PORT" "$NODE" server/index.js >> "$LOG" 2>&1 9>&- &

for _ in $(seq 1 15); do
  NEW_PID=$(lsof -ti:$PORT 2>/dev/null || true)
  [ -n "$NEW_PID" ] && break
  sleep 1
done

if [ -n "${NEW_PID:-}" ]; then
  log "✓ 启动成功 PID $NEW_PID 端口 $PORT（版本 $(cat "$DIR/.version" 2>/dev/null || echo unknown)）"
  # 首次部署（vault 未初始化）时提示初始化令牌的取法
  if [ ! -f "$DIR/data/vault.json" ]; then
    log "⚠ 尚未初始化：访问页面时需要初始化令牌，见 $LOG 或 $DIR/data/init-token"
  fi
  exit 0
fi

log "✗ 启动失败，端口 $PORT 无监听，见 $LOG"
exit 1
