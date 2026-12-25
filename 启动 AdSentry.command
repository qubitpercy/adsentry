#!/bin/bash
# AdSentry 双击启动器：启动 DNS 过滤 + 本地控制台，并自动打开浏览器
# 可覆盖端口（测试用）：ADS_DNS_PORT=5300 ADS_UI_PORT=8787 ADS_NO_OPEN=1
set -u
cd "$(dirname "$0")" || exit 1

DNS_PORT="${ADS_DNS_PORT:-5300}"
UI_PORT="${ADS_UI_PORT:-8787}"
URL="http://127.0.0.1:${UI_PORT}"
API="${URL}/api/status"

echo "=========================================="
echo "  AdSentry —— 本地 DNS 广告过滤"
echo "=========================================="
echo "项目目录: $(pwd)"
echo "DNS 端口 : ${DNS_PORT} (UDP)"
echo "控制台   : ${URL}"
echo ""

# 已在运行：直接打开控制台
if curl -fsS --max-time 1 "${API}" >/dev/null 2>&1; then
  echo "[i] 检测到 AdSentry 已在运行，直接打开控制台。"
  [ "${ADS_NO_OPEN:-0}" = "1" ] || open "${URL}"
  exit 0
fi

# 后台启动服务（日志保留在本终端）
export PYTHONUNBUFFERED=1
./adsentry.sh serve --port "${DNS_PORT}" --ui "${UI_PORT}" &
SERVER_PID=$!

cleanup() {
  if kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null
    wait "${SERVER_PID}" 2>/dev/null
  fi
  exit 0
}
trap cleanup INT TERM HUP

# 等待控制台就绪（最多 20 秒）
READY=0
for _ in $(seq 1 40); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo ""
    echo "[✗] 服务启动失败：请检查端口 ${DNS_PORT}/${UI_PORT} 是否被占用，或查看上方日志。"
    echo ""
    read -r -p "按回车键关闭窗口..." _
    exit 1
  fi
  if curl -fsS --max-time 1 "${API}" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done

if [ "${READY}" = "1" ]; then
  echo ""
  echo "[✓] 启动完成，正在打开控制台：${URL}"
  echo "    （保持此窗口打开；按 Ctrl+C 或关闭窗口即可停止服务）"
  [ "${ADS_NO_OPEN:-0}" = "1" ] || open "${URL}"
else
  echo "[!] 控制台响应超时，请稍后手动打开：${URL}"
fi

# 等待服务结束
wait "${SERVER_PID}"
STATUS=$?
trap - INT TERM HUP
echo ""
echo "[i] AdSentry 已停止（退出码 ${STATUS}）。"
read -r -p "按回车键关闭窗口..." _
