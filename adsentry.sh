#!/bin/sh
# 以项目根目录为工作目录运行 AdSentry CLI
cd "$(dirname "$0")" || exit 1
exec python3 -m adsentry "$@"