#!/bin/sh
# 恢复当前上网网卡的系统默认 DNS
# 用法：sudo scripts/unset_dns.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "请用 sudo 运行：sudo $0" >&2
  exit 1
fi

IFACE=$(route -n get default 2>/dev/null | awk '/interface: /{print $2; exit}')
SERVICE=""
if [ -n "$IFACE" ]; then
  SERVICE=$(networksetup -listnetworkserviceorder 2>/dev/null | awk -v dev="$IFACE" '
    /^\([0-9]+\)/ { name = $0; sub(/^\([0-9]+\) /, "", name) }
    /Device: / { d = $0; sub(/^.*Device: /, "", d); sub(/\).*$/, "", d); if (d == dev) { print name; exit } }
  ')
fi

if [ -z "$SERVICE" ]; then
  echo "[✗] 没识别到当前网络服务，请手动执行：networksetup -setdnsservers \"Wi-Fi\" Empty" >&2
  exit 1
fi

networksetup -setdnsservers "$SERVICE" Empty
dscacheutil -flushcache 2>/dev/null || true
killall -HUP mDNSResponder 2>/dev/null || true
echo "[✓] 已恢复「$SERVICE」的默认 DNS"