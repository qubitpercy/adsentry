"""日志扫描器：找出“已被放行、但看起来像广告/追踪”的域名，交给用户复核。"""

from __future__ import annotations

import random
import time
from pathlib import Path
from typing import Dict, List, Optional, Set

from .. import config, storage
from ..rules import RuleSet, append_user_rule
from .features import describe_feature, extract, registrable_domain, split_domain
from .model import LogisticModel

# 训练时做数据增强用的子域前缀，模拟真实请求里的主机名形态
_AUG_PREFIXES = ("ad", "ads", "track", "pixel", "log", "stat", "metrics", "click",
                 "event", "static", "cdn", "api", "sdk", "img", "rtb", "sync")

# 已知正常站点的常见基础设施子域（www./img./api. 等）：扫描时直接跳过，减少误报
_GENERIC_SUBDOMAINS = {
    "www", "m", "wap", "img", "image", "images", "static", "cdn", "asset", "assets",
    "api", "app", "open", "s", "upload", "pic", "video", "player", "live", "passport",
    "login", "map", "maps", "search", "mail", "docs", "drive", "music", "news", "blog",
    "dl", "download", "res", "resource", "file", "files", "h5", "t", "v", "w", "tv",
}


def load_known_good(rules_dir: Path) -> Set[str]:
    """常见正常站点（负样本 / 直接跳过的域名）。"""
    path = Path(rules_dir) / "top_domains.txt"
    result: Set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                result.add(line)
    return result


def build_dataset(ruleset: RuleSet, known_good: Set[str], seed: int = 7) -> List:
    """正样本 = 规则库里的拦截域名（含少量模拟子域）；负样本 = 常见正常站点。"""
    rng = random.Random(seed)
    samples = []

    pos = list(dict.fromkeys(ruleset.block_domains))  # 去重保序
    for d in pos:
        samples.append((extract(d), 1))
    for d in rng.sample(pos, k=min(len(pos), 80)):
        prefix = rng.choice(_AUG_PREFIXES)
        samples.append((extract(f"{prefix}.{d}"), 1))
    for d in rng.sample(pos, k=min(len(pos), 40)):
        prefix = rng.choice(("a1b2c3", "x7k2m9", "p3q8w1", "img-01"))
        samples.append((extract(f"{prefix}.{d}"), 1))

    neg = sorted(set(known_good) | set(ruleset.allow_exact.keys()))
    for d in neg:
        samples.append((extract(d), 0))
    for d in rng.sample(neg, k=min(len(neg), 60)):
        if not d.startswith("www."):
            samples.append((extract("www." + d), 0))
    for d in rng.sample(neg, k=min(len(neg), 40)):
        samples.append((extract(rng.choice(("m.", "api.", "app.")) + d), 0))
    return samples


def train_model(ruleset: RuleSet, rules_dir: Path, epochs: int = 15, seed: int = 7) -> LogisticModel:
    known_good = load_known_good(rules_dir)
    samples = build_dataset(ruleset, known_good, seed=seed)
    return LogisticModel.train(samples, epochs=epochs, seed=seed)


def ensure_model(ruleset: RuleSet, rules_dir: Path, model_path: Path,
                 force: bool = False, epochs: int = 15) -> LogisticModel:
    """有模型就加载，没有（或 force=True）就现场训练一份并保存。"""
    p = Path(model_path)
    if p.exists() and not force:
        try:
            return LogisticModel.load(p)
        except (OSError, ValueError):
            pass
    model = train_model(ruleset, rules_dir, epochs=epochs)
    model.save(p)
    return model


# 常见的通用片段，作为“与已知广告域名相似”的理由展示出来没有信息量
_BORING_GRAMS = {"com", "www", "^ww", "ww.", ".co", "co$", "net", "org", "gov", "edu",
                 ".cn", "cn$", ".io", "io$", "http", "ttp", "tps", "s:/", "://"}


def build_reasons(host: str, feats: Dict[str, float], model: LogisticModel) -> List[str]:
    reasons: List[str] = []
    seen = set()

    def add(text: Optional[str]) -> None:
        if text and text not in seen:
            seen.add(text)
            reasons.append(text)

    # 关键词是最直观的证据，优先展示
    for f in sorted(k for k in feats if k.startswith("kw:")):
        add(describe_feature(f))
        if len(reasons) >= 2:
            break
    for f in ("digits:high", "entropy:high", "maxlabel:l"):
        if f in feats and len(reasons) < 4:
            add(describe_feature(f))
    for f in feats:
        if (f.startswith("depth:") or f.startswith("hyph:") or f.startswith("tld:")) and len(reasons) < 4:
            add(describe_feature(f))
    gram_used = 0
    for feat, weight in model.contributions(feats, top=16):
        if len(reasons) >= 5 or gram_used >= 1:
            break
        if feat.startswith("g:") and weight >= 0.3 and feat[2:] not in _BORING_GRAMS:
            add(describe_feature(feat))
            gram_used += 1
    if not reasons:
        reasons.append("模型综合特征评分偏高")
    return reasons[:5]


def analyze_requests(
    conn,
    ruleset: RuleSet,
    model: LogisticModel,
    known_good: Set[str],
    hours: int = 24,
    threshold: float = 0.55,
    top: int = 25,
    now: Optional[float] = None,
) -> List[Dict]:
    """扫描最近 hours 小时里“被放行”的请求，给域名打分并产出候选。"""
    now = time.time() if now is None else now
    since = now - hours * 3600

    # 已被规则覆盖的 pending 候选自动结案
    for row in conn.execute("SELECT id, hostname FROM candidates WHERE status='pending'").fetchall():
        m = ruleset.match(row["hostname"])
        if m.action == "block":
            storage.set_candidate_status(conn, row["id"], "blocked")
        elif m.action == "allow":
            storage.set_candidate_status(conn, row["id"], "dismissed")

    rows = conn.execute(
        "SELECT domain, COUNT(*) AS hits FROM query_log "
        "WHERE ts >= ? AND action = 'allowed' GROUP BY domain",
        (since,),
    ).fetchall()

    results: List[Dict] = []
    for r in rows:
        host = str(r["domain"]).lower().strip(".")
        if not host or "." not in host:
            continue
        if host in known_good:
            continue
        # 正常站点的通用子域（img./static./api. ...）不当作可疑候选
        _main, sub_labels, _suffix = split_domain(host)
        if len(sub_labels) == 1 and sub_labels[0] in _GENERIC_SUBDOMAINS \
                and registrable_domain(host) in known_good:
            continue
        if ruleset.match(host).action != "none":
            continue
        feats = extract(host)
        score = model.predict(feats)
        if score < threshold:
            continue
        hits = int(r["hits"])
        results.append({
            "hostname": host,
            "hits": hits,
            "score": round(score, 4),
            "reasons": build_reasons(host, feats, model),
        })

    results.sort(key=lambda c: (c["score"], c["hits"]), reverse=True)
    results = results[:top]
    for c in results:
        c["id"] = storage.upsert_candidate(conn, c["hostname"], c["hits"], c["score"], c["reasons"], now=now)
    return results


def auto_block_candidates(conn, cands: List[Dict], rules_dir: Path, threshold: float) -> List[str]:
    """把分数 >= threshold 的候选写入 user_block.txt 并标记候选为 blocked。

    返回被自动拦截的 hostname 列表。调用方在 run_scan 之后需要 reload RuleStore 才能在
    正在运行的 DNS 服务中立即生效。
    """
    blocked: List[str] = []
    for c in cands:
        try:
            score = float(c.get("score", 0))
        except (TypeError, ValueError):
            continue
        if score < threshold:
            continue
        host = c.get("hostname")
        if not host:
            continue
        append_user_rule(rules_dir, host, allow=False)
        if c.get("id") is not None:
            storage.set_candidate_status(conn, int(c["id"]), "blocked")
        c["auto_blocked"] = True
        blocked.append(host)
    return blocked


def run_scan(
    db_path: Path,
    ruleset: RuleSet,
    model_path: Path,
    rules_dir: Path,
    hours: int = 24,
    threshold: float = 0.55,
    top: int = 25,
) -> List[Dict]:
    """独立入口：开连接 → 加载模型 → 扫描 → 写候选 →（若开启）自动拦截高置信候选。

    供 DNS 定时任务 / 控制台 / CLI 共用；返回候选列表，自动拦截的条目带 auto_blocked=True。
    """
    conn = storage.open_db(db_path)
    try:
        storage.init_db(conn)
        model = LogisticModel.load(model_path)
        known_good = load_known_good(rules_dir)
        cands = analyze_requests(conn, ruleset, model, known_good, hours=hours, threshold=threshold, top=top)
        if storage.auto_block_enabled(conn):
            auto_threshold = storage.auto_block_threshold(conn, config.DEFAULT_AUTO_BLOCK_THRESHOLD)
            auto_block_candidates(conn, cands, rules_dir, auto_threshold)
        return cands
    finally:
        conn.close()