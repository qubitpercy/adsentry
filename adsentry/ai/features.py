"""域名特征提取：字符 n-gram + 广告/追踪关键词 + 结构统计特征。

所有特征都是稀疏的 {名称: 1.0}，模型是可解释的线性模型（逻辑回归），
因此可以直接把权重最大的特征翻译成中文理由展示给用户。
"""

from __future__ import annotations

import math
import re
from typing import Dict, List, Optional, Tuple

# 常见的二级公共后缀（简化版 Public Suffix List，够原型用）
MULTI_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "com.au", "co.uk", "co.jp", "co.kr", "com.sg",
    "com.ru", "com.br", "co.in", "co.nz",
}

# 广告 / 追踪域名里高频出现的前缀词
KEYWORD_PREFIXES = (
    "advert", "adserver", "adservice", "adsystem", "adx", "ads", "adclick", "click",
    "pixel", "track", "analytic", "measure", "metric", "stats", "telemetry",
    "banner", "sponsor", "beacon", "affiliate", "collect", "impression",
    "promo", "syndicat", "doubleclick", "umeng", "cnzz", "tanx", "alimama",
    "mmstat", "pangle", "monetiz", "commercial", "retarget", "popup",
)

# 较短、容易误伤的词只做整 token 匹配
SHORT_EXACT_KEYWORDS = {"ad", "ads", "adx", "adv", "rtb", "ssp", "dsp", "gdt", "tgd", "stat"}


def split_domain(host: str) -> Tuple[str, List[str], str]:
    """拆出 (主域标签, 子域标签列表, 后缀)。例：a.b.ad-cdn.com.cn -> (ad-cdn, [a,b], com.cn)"""
    host = host.strip().lower().strip(".")
    labels = [l for l in host.split(".") if l]
    if not labels:
        return host, [], ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        suffix = ".".join(labels[-2:])
        rest = labels[:-2]
    elif len(labels) >= 2:
        suffix = labels[-1]
        rest = labels[:-1]
    else:
        return labels[0], [], ""
    main = rest[-1] if rest else labels[0]
    sub = rest[:-1] if len(rest) > 1 else []
    return main, sub, suffix


def registrable_domain(host: str) -> str:
    """简化版 eTLD+1，例：a.b.ads.example.com.cn -> example.com.cn"""
    main, _sub, suffix = split_domain(host)
    return f"{main}.{suffix}" if suffix else main


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract(host: str) -> Dict[str, float]:
    """把主机名转成特征字典。"""
    host = host.strip().lower().strip(".")
    feats: Dict[str, float] = {}
    if not host:
        return feats

    # 1) 字符 n-gram（3/4-gram，带边界符），抓“看起来像广告域名”的字符串模式
    padded = "^" + host + "$"
    for n in (3, 4):
        for i in range(len(padded) - n + 1):
            feats["g:" + padded[i:i + n]] = 1.0

    main, sub, suffix = split_domain(host)

    # 分词：按非字母数字切分
    tokens: List[str] = []
    for lbl in host.split("."):
        tokens.extend(t for t in re.split(r"[^a-z0-9]+", lbl) if t)
    token_set = set(tokens)

    # 2) 关键词特征
    kw_hits = 0
    for kw in KEYWORD_PREFIXES:
        if any(t == kw or t.startswith(kw) for t in token_set):
            feats["kw:" + kw] = 1.0
            kw_hits += 1
    for kw in SHORT_EXACT_KEYWORDS:
        if kw in token_set:
            feats["kw:" + kw] = 1.0
            kw_hits += 1

    # 3) 结构统计特征
    length = len(host)
    feats["len:" + ("s" if length <= 10 else "m" if length <= 20 else "l" if length <= 32 else "xl")] = 1.0

    depth = max(0, len(host.split(".")) - 2)
    if depth > 0:
        feats["depth:" + str(min(depth, 4))] = 1.0

    digits = sum(c.isdigit() for c in main) / max(1, len(main))
    feats["digits:" + ("none" if digits == 0 else "low" if digits <= 0.2 else "mid" if digits <= 0.4 else "high")] = 1.0

    feats["hyph:" + str(min(host.count("-"), 3))] = 1.0

    ent = shannon_entropy(main)
    feats["entropy:" + ("low" if ent < 2.3 else "mid" if ent < 3.2 else "high")] = 1.0

    if suffix:
        feats["tld:" + suffix] = 1.0

    max_label = max(len(l) for l in host.split("."))
    feats["maxlabel:" + ("s" if max_label <= 8 else "m" if max_label <= 16 else "l")] = 1.0

    feats["kwcount:" + ("0" if kw_hits == 0 else "1" if kw_hits == 1 else "2+")] = 1.0
    return feats


def describe_feature(feat: str) -> Optional[str]:
    """把特征名翻译成用户可读的中文理由；不值得展示的返回 None。"""
    if feat.startswith("kw:"):
        return f"命中广告/追踪特征词「{feat[3:]}」"
    if feat == "digits:high":
        return "主域数字占比高，像是自动生成的域名"
    if feat == "digits:mid":
        return "主域数字占比较高"
    if feat == "entropy:high":
        return "主域名字符串随机程度高"
    if feat.startswith("depth:"):
        d = int(feat.split(":", 1)[1])
        return f"子域名嵌套 {d} 层" if d >= 2 else None
    if feat.startswith("hyph:"):
        return "域名含多个连字符" if int(feat.split(":", 1)[1]) >= 2 else None
    if feat.startswith("tld:"):
        tld = feat[4:]
        if tld in ("com", "cn", "net", "org", "io", "co.jp", "com.cn"):
            return None
        return f"顶级域 .{tld} 常见于广告/追踪域名"
    if feat == "maxlabel:l":
        return "存在超长标签，疑似随机生成的子域"
    if feat.startswith("len:"):
        return "域名整体偏长" if feat[4:] in ("l", "xl") else None
    if feat == "kwcount:2+":
        return "同时命中多个广告/追踪特征词"
    if feat.startswith("g:"):
        return f"域名片段「{feat[2:]}」常见于已知广告域名"
    return None