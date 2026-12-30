"""路径与默认配置。

数据目录默认在项目的 data/ 下，可用环境变量 ADSENTRY_HOME 覆盖。
所有函数每次调用时读取环境变量，方便测试时隔离临时目录。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_DNS_HOST = "127.0.0.1"
DEFAULT_DNS_PORT = 5300          # 非特权端口，方便直接试跑（5353 在 macOS 上常被 mDNS 等占用）；接管系统 DNS 时用 53（需 sudo）
DEFAULT_UI_PORT = 8787
DEFAULT_UPSTREAMS: Tuple[str, ...] = ("223.5.5.5", "119.29.29.29", "8.8.8.8")
DEFAULT_THRESHOLD = 0.55         # AI 候选判定阈值
DEFAULT_AUTO_BLOCK_THRESHOLD = 0.95  # AI 自动拦截阈值（分数 >= 该值自动写入拦截规则）
DEFAULT_SCAN_HOURS = 24


def home() -> Path:
    override = os.environ.get("ADSENTRY_HOME")
    return Path(override) if override else BASE_DIR / "data"


def db_path() -> Path:
    return home() / "adsentry.db"


def rules_dir() -> Path:
    return home() / "rules"


def model_path() -> Path:
    return home() / "model.json"


def ensure_dirs() -> None:
    rules_dir().mkdir(parents=True, exist_ok=True)
    (rules_dir() / "imported").mkdir(parents=True, exist_ok=True)