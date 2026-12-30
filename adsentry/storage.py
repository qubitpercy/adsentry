"""SQLite 存储：请求日志（query_log）与 AI 候选（candidates）。"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS query_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT,
    client TEXT,
    action TEXT NOT NULL,          -- blocked | allowed | error
    rule TEXT,
    source TEXT,
    latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_query_ts ON query_log(ts);
CREATE INDEX IF NOT EXISTS idx_query_domain ON query_log(domain);

CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    hits INTEGER DEFAULT 0,
    score REAL DEFAULT 0,
    reasons TEXT DEFAULT '[]',     -- JSON 数组：中文解释
    status TEXT DEFAULT 'pending', -- pending | blocked | dismissed
    created_at REAL,
    updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_candidates_status ON candidates(status);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS cosmetic_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,          -- 站点域名，* 表示所有站点
    selector TEXT NOT NULL,        -- CSS 选择器
    created_at REAL NOT NULL,
    UNIQUE(domain, selector)
);
"""


def open_db(db_path: Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


# ---------------------------------------------------------------- settings / 过滤开关

FILTER_KEY = "filter_enabled"
AUTO_BLOCK_KEY = "auto_block_enabled"
AUTO_BLOCK_THRESHOLD_KEY = "auto_block_threshold"


def get_setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    except sqlite3.Error:
        return default
    return row["value"] if row is not None else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)", (key, str(value)))
    conn.commit()


def filter_enabled(conn: sqlite3.Connection) -> bool:
    """过滤总开关，默认开启。控制台、CLI、DNS 服务共用这一份（存在 settings 表）。"""
    return get_setting(conn, FILTER_KEY, "1") != "0"


def set_filter_enabled(conn: sqlite3.Connection, enabled: bool) -> None:
    set_setting(conn, FILTER_KEY, "1" if enabled else "0")


def auto_block_enabled(conn: sqlite3.Connection) -> bool:
    """AI 自动拦截开关，默认开启。开启后扫描出的高置信候选会自动写入用户拦截规则。"""
    return get_setting(conn, AUTO_BLOCK_KEY, "1") != "0"


def set_auto_block_enabled(conn: sqlite3.Connection, enabled: bool) -> None:
    set_setting(conn, AUTO_BLOCK_KEY, "1" if enabled else "0")


def auto_block_threshold(conn: sqlite3.Connection, default: float = 0.95) -> float:
    raw = get_setting(conn, AUTO_BLOCK_THRESHOLD_KEY, None)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    if value != value:  # NaN
        return default
    return max(0.0, min(1.0, value))


def set_auto_block_threshold(conn: sqlite3.Connection, threshold: float) -> None:
    value = max(0.0, min(1.0, float(threshold)))
    set_setting(conn, AUTO_BLOCK_THRESHOLD_KEY, f"{value:.4f}")


# ---------------------------------------------------------------- 页面元素移除规则

def add_cosmetic_rule(
    conn: sqlite3.Connection, domain: str, selector: str, now: Optional[float] = None
) -> tuple:
    """新增一条元素隐藏规则；返回 (rule_dict, 是否新增)。重复的 (domain, selector) 不重复写入。"""
    now = time.time() if now is None else now
    cur = conn.execute(
        "INSERT OR IGNORE INTO cosmetic_rules(domain, selector, created_at) VALUES(?, ?, ?)",
        (domain, selector, now),
    )
    added = cur.rowcount > 0
    conn.commit()
    row = conn.execute(
        "SELECT id, domain, selector, created_at FROM cosmetic_rules WHERE domain = ? AND selector = ?",
        (domain, selector),
    ).fetchone()
    return dict(row), added


def list_cosmetic_rules(conn: sqlite3.Connection) -> List[Dict]:
    rows = conn.execute(
        "SELECT id, domain, selector, created_at FROM cosmetic_rules ORDER BY id DESC"
    ).fetchall()
    return [dict(r) for r in rows]


def delete_cosmetic_rule(conn: sqlite3.Connection, rid: int) -> bool:
    cur = conn.execute("DELETE FROM cosmetic_rules WHERE id = ?", (int(rid),))
    conn.commit()
    return cur.rowcount > 0


def count_cosmetic_rules(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM cosmetic_rules").fetchone()[0])


# ---------------------------------------------------------------- query_log

def insert_logs(conn: sqlite3.Connection, rows: List[Dict]) -> None:
    conn.executemany(
        "INSERT INTO query_log(ts, domain, qtype, client, action, rule, source, latency_ms) "
        "VALUES(:ts, :domain, :qtype, :client, :action, :rule, :source, :latency_ms)",
        rows,
    )
    conn.commit()


def query_logs(
    conn: sqlite3.Connection,
    limit: int = 100,
    action: Optional[str] = None,
    q: Optional[str] = None,
) -> List[Dict]:
    sql = "SELECT id, ts, domain, qtype, client, action, rule, source, latency_ms FROM query_log"
    where: List[str] = []
    args: List = []
    if action:
        where.append("action = ?")
        args.append(action)
    if q:
        where.append("domain LIKE ?")
        args.append(f"%{q}%")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def summary(conn: sqlite3.Connection, now: Optional[float] = None) -> Dict:
    now = time.time() if now is None else now
    today = datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    row = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(action='blocked'), 0) AS blocked "
        "FROM query_log WHERE ts >= ?", (today,)
    ).fetchone()
    today_total, today_blocked = int(row["total"]), int(row["blocked"])

    row = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(action='blocked'), 0) AS blocked FROM query_log"
    ).fetchone()
    all_total, all_blocked = int(row["total"]), int(row["blocked"])

    pending = conn.execute("SELECT COUNT(*) FROM candidates WHERE status='pending'").fetchone()[0]

    hourly = [{"hour": h, "total": 0, "blocked": 0} for h in range(24)]
    rows = conn.execute(
        "SELECT CAST((ts - ?) / 3600 AS INTEGER) AS h, COUNT(*) AS total, "
        "COALESCE(SUM(action='blocked'), 0) AS blocked "
        "FROM query_log WHERE ts >= ? GROUP BY h",
        (today, today),
    ).fetchall()
    for r in rows:
        h = int(r["h"])
        if 0 <= h < 24:
            hourly[h] = {"hour": h, "total": int(r["total"]), "blocked": int(r["blocked"])}

    top_blocked = [
        {"domain": r["domain"], "count": int(r["count"])}
        for r in conn.execute(
            "SELECT domain, COUNT(*) AS count FROM query_log "
            "WHERE ts >= ? AND action='blocked' GROUP BY domain ORDER BY count DESC LIMIT 5",
            (today,),
        ).fetchall()
    ]

    return {
        "today_total": today_total,
        "today_blocked": today_blocked,
        "today_block_rate": round(today_blocked / today_total, 4) if today_total else 0.0,
        "all_total": all_total,
        "all_blocked": all_blocked,
        "pending_candidates": int(pending),
        "hourly": hourly,
        "top_blocked": top_blocked,
    }


# --------------------------------------------------------------- candidates

def upsert_candidate(
    conn: sqlite3.Connection,
    hostname: str,
    hits: int,
    score: float,
    reasons: List[str],
    now: Optional[float] = None,
) -> int:
    now = time.time() if now is None else now
    reasons_json = json.dumps(reasons, ensure_ascii=False)
    row = conn.execute("SELECT id, status FROM candidates WHERE hostname = ?", (hostname,)).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO candidates(hostname, hits, score, reasons, status, created_at, updated_at) "
            "VALUES(?, ?, ?, ?, 'pending', ?, ?)",
            (hostname, hits, score, reasons_json, now, now),
        )
        cid = int(cur.lastrowid)
    else:
        cid = int(row["id"])
        if row["status"] == "pending":
            conn.execute(
                "UPDATE candidates SET hits=?, score=?, reasons=?, updated_at=? WHERE id=?",
                (hits, score, reasons_json, now, cid),
            )
        else:
            conn.execute(
                "UPDATE candidates SET hits=?, score=?, updated_at=? WHERE id=?",
                (hits, score, now, cid),
            )
    conn.commit()
    return cid


def get_candidate(conn: sqlite3.Connection, cid: int) -> Optional[Dict]:
    row = conn.execute("SELECT * FROM candidates WHERE id = ?", (cid,)).fetchone()
    if row is None:
        return None
    return _candidate_row(row)


def list_candidates(
    conn: sqlite3.Connection, status: Optional[str] = "pending", limit: int = 50
) -> List[Dict]:
    sql = "SELECT * FROM candidates"
    args: List = []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    sql += " ORDER BY score DESC, hits DESC LIMIT ?"
    args.append(int(limit))
    return [_candidate_row(r) for r in conn.execute(sql, args).fetchall()]


def set_candidate_status(conn: sqlite3.Connection, cid: int, status: str) -> None:
    conn.execute(
        "UPDATE candidates SET status = ?, updated_at = ? WHERE id = ?",
        (status, time.time(), cid),
    )
    conn.commit()


def candidate_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    counts = {"pending": 0, "blocked": 0, "dismissed": 0}
    for r in conn.execute("SELECT status, COUNT(*) AS c FROM candidates GROUP BY status").fetchall():
        counts[r["status"]] = int(r["c"])
    return counts


def _candidate_row(row: sqlite3.Row) -> Dict:
    d = dict(row)
    try:
        d["reasons"] = json.loads(d.get("reasons") or "[]")
    except (ValueError, TypeError):
        d["reasons"] = []
    return d