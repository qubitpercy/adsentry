"""过滤规则解析与匹配。

支持的规则写法（自动识别）：
  ||ads.example.com^          AdBlock 语法：拦截 ads.example.com 及其所有子域
  @@||ok.example.com^         AdBlock 例外语法：放行
  ads.example.com             裸域名：拦截自身及所有子域
  *.ads.example.com           通配符（* 匹配任意字符）
  0.0.0.0 ads.example.com     hosts 格式
  ! 开头 / # 开头 / [Adblock Plus]   注释与文件头

不支持（会被跳过）：URL 路径规则（|http://...）、正则规则（/.../）、元素隐藏规则（##...）。
DNS 层只能按域名/主机名过滤，这也是本原型与证书 MITM 方案的能力边界。
"""

from __future__ import annotations

import re
import threading
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$"
)

_HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0"}
_SKIP_HOSTS = {
    "localhost", "localhost.localdomain", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "local",
}


def normalize_domain(s: str) -> str:
    return s.strip().lower().rstrip(".")


def domain_from_url_input(text: str) -> Optional[str]:
    """从用户输入里提取规范化域名，支持完整网址、域名、||domain^、*.domain。

    例：https://ad.example.com:8443/banner?x=1 → ad.example.com
    无法识别时返回 None。
    """
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s:
        return None
    # AdBlock 域名规则写法
    if s.startswith("||"):
        s = s[2:].split("^", 1)[0].split("$", 1)[0].strip()
    elif s.startswith("@@||"):
        s = s[4:].split("^", 1)[0].split("$", 1)[0].strip()
    if not s:
        return None
    if s.startswith("//"):
        s = "http:" + s
    if "://" not in s:
        # 容忍 example.com/path?x#y、*.example.com、example.com:8080/path
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
        if s.startswith("*."):
            s = s[2:]
        if not s:
            return None
        s = "http://" + s
    try:
        host = urlparse(s).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.strip().strip(".")
    if host.startswith("*."):
        host = host[2:]
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    host = normalize_domain(host)
    if len(host) > 253 or not DOMAIN_RE.match(host):
        return None
    return host


@dataclass
class Match:
    action: str                 # "block" | "allow" | "none"
    rule: Optional[str] = None  # 命中的规则文本
    source: Optional[str] = None


def _wildcard_to_regex(pattern: str) -> re.Pattern:
    return re.compile("^" + ".*".join(re.escape(p) for p in pattern.split("*")) + "$")


def parse_filter_line(line: str) -> Optional[Tuple[str, bool]]:
    """解析一行规则，返回 (domain, allow)；无法识别/注释/不支持返回 None。"""
    line = line.strip()
    if not line or line[0] in "!#[":
        return None

    allow = False
    body = line
    if body.startswith("@@"):
        allow = True
        body = body[2:].strip()

    # 只有 ||domain^ 这种域名级规则才可用；URL 路径规则跳过
    if body.startswith("||"):
        body = body[2:].split("$", 1)[0].strip()
        body = body.split("/", 1)[0]
        body = body.strip("^|").strip()
        if not body or " " in body:
            return None
        return body.lower(), allow

    # |http://... 或 /regex/ 跳过
    if body.startswith("|") or body.startswith("/"):
        return None
    # 元素隐藏等修饰规则跳过
    if "##" in body or "#@#" in body or "#?#" in body or "#$#" in body:
        return None

    # hosts 格式：0.0.0.0 domain.com  # 注释
    if "#" in body:
        body = body.split("#", 1)[0].strip()
    if not body:
        return None

    parts = body.split()
    if len(parts) >= 2 and parts[0] in _HOSTS_IPS:
        host = parts[1].lower().rstrip(".")
        if host in _SKIP_HOSTS:
            return None
        return host, allow
    if len(parts) == 1:
        host = parts[0].lower().rstrip(".")
        return host, allow
    return None


class RuleSet:
    """内存规则索引：allow 优先于 block；后缀匹配（domain 命中自身及所有子域）。"""

    def __init__(self) -> None:
        self.block_exact: Dict[str, str] = {}
        self.allow_exact: Dict[str, str] = {}
        # (原始模式, 编译后的正则, 来源)
        self.block_wild: List[Tuple[str, re.Pattern, str]] = []
        self.allow_wild: List[Tuple[str, re.Pattern, str]] = []
        self.counts: Counter = Counter()
        self.skipped = 0
        # 纯域名拦截规则（用于 AI 训练正样本）
        self.block_domains: List[str] = []

    def add_rule(self, domain: str, allow: bool, source: str) -> bool:
        domain = normalize_domain(domain)
        if not domain:
            self.skipped += 1
            return False
        if "*" in domain:
            wild = self.allow_wild if allow else self.block_wild
            if any(existing == domain for existing, _, _ in wild):
                return False
            wild.append((domain, _wildcard_to_regex(domain), source))
            self.counts[source] += 1
            return True
        if not DOMAIN_RE.match(domain):
            self.skipped += 1
            return False
        table = self.allow_exact if allow else self.block_exact
        if domain in table:
            return False
        table[domain] = source
        if not allow:
            self.block_domains.append(domain)
        self.counts[source] += 1
        return True

    def total_rules(self) -> int:
        return len(self.block_exact) + len(self.allow_exact) + len(self.block_wild) + len(self.allow_wild)

    def match(self, qname: str) -> Match:
        q = normalize_domain(qname)
        if not q:
            return Match("none")
        labels = q.split(".")
        suffixes = [".".join(labels[i:]) for i in range(len(labels))]

        for s in suffixes:
            src = self.allow_exact.get(s)
            if src:
                return Match("allow", s, src)
        for pat_s, pat, src in self.allow_wild:
            if pat.match(q):
                return Match("allow", pat_s, src)

        for s in suffixes:
            src = self.block_exact.get(s)
            if src:
                return Match("block", s, src)
        for pat_s, pat, src in self.block_wild:
            if pat.match(q):
                return Match("block", pat_s, src)
        return Match("none")


def load_rules_from_dir(rules_dir: Path) -> RuleSet:
    """加载规则目录：builtin.txt、wechat.txt、imported/*.txt、user_block.txt、user_allow.txt。"""
    rules_dir = Path(rules_dir)
    rs = RuleSet()
    if not rules_dir.exists():
        return rs

    files: List[Tuple[Path, str, Optional[bool]]] = []
    builtin = rules_dir / "builtin.txt"
    if builtin.exists():
        files.append((builtin, "内置规则", None))
    wechat = rules_dir / "wechat.txt"
    if wechat.exists():
        files.append((wechat, "微信广告", None))
    imported_dir = rules_dir / "imported"
    if imported_dir.exists():
        for p in sorted(imported_dir.glob("*.txt")):
            files.append((p, f"导入:{p.stem}", None))
    user_block = rules_dir / "user_block.txt"
    if user_block.exists():
        files.append((user_block, "用户拦截", False))
    user_allow = rules_dir / "user_allow.txt"
    if user_allow.exists():
        files.append((user_allow, "用户放行", True))

    for path, source, forced_allow in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            parsed = parse_filter_line(line)
            if parsed is None:
                continue
            domain, allow = parsed
            if forced_allow is not None:
                allow = forced_allow
            rs.add_rule(domain, allow, source)
    return rs


def append_user_rule(rules_dir: Path, domain: str, allow: bool = False) -> Path:
    """把一条用户规则追加到 user_block.txt / user_allow.txt。"""
    domain = normalize_domain(domain)
    rules_dir = Path(rules_dir)
    rules_dir.mkdir(parents=True, exist_ok=True)
    path = rules_dir / ("user_allow.txt" if allow else "user_block.txt")
    if not path.exists():
        header = (
            "# 用户放行规则（每行一个域名，支持 ||domain^ 语法）\n"
            if allow
            else "# 用户拦截规则（每行一个域名，支持 ||domain^ 语法）\n"
        )
        path.write_text(header, encoding="utf-8")
    content = path.read_text(encoding="utf-8", errors="ignore")
    line = f"||{domain}^"
    existing = {l.strip() for l in content.splitlines()}
    if line in existing:
        return path
    with path.open("a", encoding="utf-8") as f:
        if content and not content.endswith("\n"):
            f.write("\n")
        f.write(line + "\n")
    return path


class RuleStore:
    """持有当前 RuleSet，支持热重载（DNS 服务与 Web 控制台共享）。"""

    def __init__(self, rules_dir: Path) -> None:
        self.rules_dir = Path(rules_dir)
        self._lock = threading.Lock()
        self._rules = load_rules_from_dir(self.rules_dir)

    @property
    def rules(self) -> RuleSet:
        return self._rules

    def reload(self) -> RuleSet:
        with self._lock:
            self._rules = load_rules_from_dir(self.rules_dir)
            return self._rules