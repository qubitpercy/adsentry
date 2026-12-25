"""进程内共享的运行状态（DNS 服务 / 定时扫描 / 控制台之间）。"""

from __future__ import annotations

import time
from typing import Optional, Tuple


class Runtime:
    def __init__(self) -> None:
        self.dns_running: bool = False
        self.dns_host: str = ""
        self.dns_port: int = 0
        self.upstreams: Tuple[str, ...] = ()
        self.started_at: float = time.time()
        self.last_scan: Optional[float] = None
        self.last_candidates: Optional[int] = None