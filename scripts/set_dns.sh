#!/bin/sh
# 把当前上网网卡的 DNS 指向本机 127.0.0.1（需要 AdSentry 正在监听 53 端口）
# 用法：sudo scripts/set_dns.sh
# 恢复：sudo scripts/unset_dns.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "请用 sudo 运行：sudo $0" >&2
  exit 1
fi

IFACE=$(route -n get default 2>/dev/null | awk '/interface: /{print $2; exit}')
if [ -z "$IFACE" ]; then
  echo "[✗] 找不到默认路由网卡，请手动执行：networksetup -setdnsservers \"Wi-Fi\" 127.0.0.1" >&2
  exit 1
fi

SERVICE=$(networksetup -listnetworkserviceorder 2>/dev/null | awk -v dev="$IFACE" '
  /^\([0-9]+\)/ { name = $0; sub(/^\([0-9]+\) /, "", name) }
  /Device: / { d = $0; sub(/^.*Device: /, "", d); sub(/\).*$/, "", d); if (d == dev) { print name; exit } }
')

if [ -z "$SERVICE" ]; then
  echo "[✗] 网卡 $IFACE 没有对应的网络服务名，请手动执行：networksetup -setdnsservers \"Wi-Fi\" 127.0.0.1" >&2
  exit 1
fi

networksetup -setdnsservers "$SERVICE" 127.0.0.1
dscacheutil -flushcache 2>/dev/null || true
killall -HUP mDNSResponder 2>/dev/null || true

echo "[✓] 已把网络服务「$SERVICE」（网卡 $IFACE）的 DNS 设为 127.0.0.1"
echo "    请确认 AdSentry 正在监听 53 端口：sudo /usr/bin/python3 -m adsentry serve --port 53"
echo "    恢复系统默认 DNS：sudo scripts/unset_dns.sh"