"""本地 Web 控制台（stdlib http.server，无第三方依赖）。

页面：adsentry/web/index.html（单文件，内联 CSS/JS）
API：
  GET  /api/status       运行状态、规则/模型信息、过滤开关状态
  GET  /api/summary      统计汇总 + 今日 24 小时分布 + 今日拦截 Top
  GET  /api/logs         最近日志（?limit=&action=&q=）
  GET  /api/candidates   AI 候选（?status=pending|blocked|dismissed|all）
  POST /api/filter       {"enabled": true|false} 开关广告过滤（立即生效）
  POST /api/auto-block   {"enabled": true|false, "threshold": 0.95} 开关 AI 自动拦截（可选改阈值）
  POST /api/rules        {"url": "https://ad.example.com/path"} 手动添加拦截网址（提取域名，立即生效）
  GET  /api/cosmetic     页面元素移除规则列表（浏览器扩展同步用）
  POST /api/cosmetic     {"domain": "jable.tv", "selector": ".ad-banner"} 新增元素隐藏规则
  POST /api/cosmetic/delete {"id": 1} 删除元素隐藏规则（DELETE /api/cosmetic?id=1 等价）
  POST /api/candidates   {"id": 1, "action": "block" | "dismiss"}
  POST /api/scan         立即用 AI 扫描一次日志
"""

from __future__ import annotations

import json
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict
from urllib.parse import parse_qs, urlparse

from . import config, storage
from .ai import analyzer
from .ai.model import LogisticModel
from .rules import append_user_rule, domain_from_url_input

PAGE_PATH = Path(__file__).resolve().parent / "web" / "index.html"


def normalize_cosmetic_domain(raw) -> str:
    """元素规则的作用域名：* 表示所有站点；网址/裸域统一提取并去掉开头的 www.。"""
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if text == "*":
        return "*"
    domain = domain_from_url_input(text)
    if not domain:
        return ""
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def validate_cosmetic_selector(raw) -> str:
    """校验 CSS 选择器。返回清理后的选择器；非法时返回空字符串。

    拒绝换行/控制字符和会破坏扩展注入 <style> 的字符（{ } ; <）。
    合法选择器可包含空格、>、+、~、:、[attr="x"] 等。
    """
    if not isinstance(raw, str):
        return ""
    selector = raw.strip()
    if not selector or len(selector) > 1000:
        return ""
    if selector.startswith("@"):
        return ""
    if any(ord(ch) < 32 or ch in "{};<" for ch in selector):
        return ""
    return selector


def make_handler(ctx: Dict):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AdSentryUI/0.1"

        # 静默默认访问日志，避免刷屏
        def log_message(self, fmt, *args):  # noqa: A003
            return

        # -- 响应工具
        def _send_json(self, obj, status: int = 200) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self) -> None:
            try:
                body = PAGE_PATH.read_bytes()
            except OSError:
                self._send_json({"error": "web/index.html 不存在"}, 500)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _conn(self):
            conn = storage.open_db(ctx["db_path"])
            storage.init_db(conn)
            return conn

        # -- 状态
        def _status(self) -> Dict:
            runtime = ctx["runtime"]
            ruleset = ctx["rule_store"].rules
            model_meta: Dict = {}
            try:
                model_meta = LogisticModel.load(ctx["model_path"]).meta
            except (OSError, ValueError):
                pass
            conn = self._conn()
            try:
                filter_on = storage.filter_enabled(conn)
                auto_block_on = storage.auto_block_enabled(conn)
                auto_block_threshold = storage.auto_block_threshold(conn, config.DEFAULT_AUTO_BLOCK_THRESHOLD)
                cosmetic_total = storage.count_cosmetic_rules(conn)
            finally:
                conn.close()
            return {
                "dns_running": bool(getattr(runtime, "dns_running", False)),
                "dns_host": getattr(runtime, "dns_host", ""),
                "dns_port": getattr(runtime, "dns_port", 0),
                "upstreams": list(getattr(runtime, "upstreams", ()) or ()),
                "filter_enabled": bool(filter_on),
                "auto_block_enabled": bool(auto_block_on),
                "auto_block_threshold": auto_block_threshold,
                "cosmetic_rules_total": cosmetic_total,
                "rules_total": ruleset.total_rules(),
                "rules_by_source": dict(ruleset.counts),
                "model": model_meta,
                "threshold": ctx["threshold"],
                "scan_hours": ctx["scan_hours"],
                "scan_interval": getattr(runtime, "scan_interval", 0),
                "last_scan": getattr(runtime, "last_scan", None),
                "last_scan_source": getattr(runtime, "last_scan_source", ""),
                "last_candidates": getattr(runtime, "last_candidates", None),
            }

        # -- GET
        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            try:
                if path in ("/", "/index.html"):
                    return self._send_html()

                if path == "/api/status":
                    return self._send_json(self._status())

                if path == "/api/summary":
                    conn = self._conn()
                    try:
                        data = storage.summary(conn)
                        data["candidate_counts"] = storage.candidate_counts(conn)
                    finally:
                        conn.close()
                    return self._send_json(data)

                if path == "/api/logs":
                    try:
                        limit = min(500, max(1, int(qs.get("limit", ["120"])[0])))
                    except ValueError:
                        limit = 120
                    action = qs.get("action", [""])[0] or None
                    if action in ("all", ""):
                        action = None
                    q = qs.get("q", [""])[0].strip() or None
                    conn = self._conn()
                    try:
                        rows = storage.query_logs(conn, limit=limit, action=action, q=q)
                    finally:
                        conn.close()
                    return self._send_json({"logs": rows})

                if path == "/api/candidates":
                    status = qs.get("status", ["pending"])[0]
                    conn = self._conn()
                    try:
                        rows = storage.list_candidates(conn, status=None if status == "all" else status)
                    finally:
                        conn.close()
                    return self._send_json({"candidates": rows})

                if path == "/api/cosmetic":
                    conn = self._conn()
                    try:
                        rows = storage.list_cosmetic_rules(conn)
                    finally:
                        conn.close()
                    return self._send_json({"rules": rows, "count": len(rows)})

                return self._send_json({"error": "not found"}, 404)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                return self._send_json({"error": str(exc)}, 500)

        # -- POST
        def do_POST(self):  # noqa: N802
            parsed = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, TypeError):
                body = {}
            try:
                if parsed.path == "/api/filter":
                    return self._set_filter(body)
                if parsed.path == "/api/auto-block":
                    return self._set_auto_block(body)
                if parsed.path == "/api/rules":
                    return self._add_rule(body)
                if parsed.path == "/api/cosmetic":
                    return self._add_cosmetic(body)
                if parsed.path == "/api/cosmetic/delete":
                    return self._delete_cosmetic(body.get("id") if isinstance(body, dict) else None)
                if parsed.path == "/api/candidates":
                    return self._decide(body)
                if parsed.path == "/api/scan":
                    return self._scan()
                return self._send_json({"error": "not found"}, 404)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                return self._send_json({"error": str(exc)}, 500)

        def _set_filter(self, body: Dict):
            """广告过滤总开关：写 settings 表，DNS 服务每条查询实时读取，无需重启。"""
            enabled = body.get("enabled")
            if isinstance(enabled, str):
                enabled = enabled.strip().lower() in ("1", "true", "on", "yes")
            if enabled is None:
                return self._send_json({"error": "缺少 enabled 字段"}, 400)
            enabled = bool(enabled)
            conn = self._conn()
            try:
                storage.set_filter_enabled(conn, enabled)
            finally:
                conn.close()
            return self._send_json({
                "ok": True,
                "filter_enabled": enabled,
                "message": "广告过滤已开启：命中规则的域名恢复拦截" if enabled
                           else "广告过滤已关闭：所有域名直接转发上游，不再拦截",
            })

        def _set_auto_block(self, body: Dict):
            """AI 自动拦截开关：高分候选自动写入拦截规则并标记 blocked。"""
            if not isinstance(body, dict):
                body = {}
            enabled = body.get("enabled")
            if isinstance(enabled, str):
                enabled = enabled.strip().lower() in ("1", "true", "on", "yes")
            if enabled is None:
                return self._send_json({"error": "缺少 enabled 字段"}, 400)
            enabled = bool(enabled)
            threshold = None
            if body.get("threshold") is not None:
                try:
                    threshold = float(body.get("threshold"))
                except (TypeError, ValueError):
                    return self._send_json({"error": "threshold 必须是 0~1 之间的数字"}, 400)
                if not (0.0 < threshold <= 1.0) or threshold != threshold:
                    return self._send_json({"error": "threshold 必须在 0~1 之间"}, 400)
            conn = self._conn()
            try:
                storage.set_auto_block_enabled(conn, enabled)
                if threshold is not None:
                    storage.set_auto_block_threshold(conn, threshold)
                effective = storage.auto_block_threshold(conn, config.DEFAULT_AUTO_BLOCK_THRESHOLD)
            finally:
                conn.close()
            message = (
                f"AI 自动拦截已开启：置信度 ≥ {effective:.2f} 的候选会自动加入拦截规则"
                if enabled else "AI 自动拦截已关闭：候选只提示，不再自动拦截"
            )
            return self._send_json({
                "ok": True,
                "auto_block_enabled": enabled,
                "auto_block_threshold": effective,
                "message": message,
            })

        def _add_rule(self, body: Dict):
            """手动添加拦截网址：兼容完整 URL / 裸域名 / ||domain^，写 user_block.txt 并热加载。"""
            if not isinstance(body, dict):
                body = {}
            raw = body.get("url")
            if not isinstance(raw, str) or not raw.strip():
                raw = body.get("domain")
            if not isinstance(raw, str) or not raw.strip():
                return self._send_json({"error": "请输入要过滤的网址或域名"}, 400)
            if len(raw) > 2048:
                return self._send_json({"error": "输入太长，请输入单个网址或域名"}, 400)
            domain = domain_from_url_input(raw)
            if not domain:
                return self._send_json({
                    "error": "无法识别的网址或域名（示例：https://ad.example.com/banner 或 ad.example.com）"
                }, 400)

            store = ctx["rule_store"]
            before = store.rules.match(domain)
            if before.action == "allow":
                src = f"，来源 {before.source}" if before.source else ""
                return self._send_json({
                    "error": f"该域名在放行规则中（{before.rule}{src}），放行优先于拦截，请先移除放行规则"
                }, 409)
            if before.action == "block":
                return self._send_json({
                    "ok": True, "domain": domain, "added": False,
                    "message": f"该域名已在拦截规则中：{domain}（{before.source or '已有规则'}）",
                })

            append_user_rule(config.rules_dir(), domain, allow=False)
            ruleset = store.reload()
            # 同一域名（或其子域）的待复核候选一并结案
            conn = self._conn()
            try:
                for row in conn.execute("SELECT id, hostname FROM candidates WHERE status='pending'").fetchall():
                    if ruleset.match(row["hostname"]).action == "block":
                        storage.set_candidate_status(conn, row["id"], "blocked")
            finally:
                conn.close()
            return self._send_json({
                "ok": True, "domain": domain, "added": True,
                "message": f"已添加拦截规则：{domain}（立即生效）",
            })

        def _add_cosmetic(self, body: Dict):
            """新增页面元素移除规则：{domain, selector}，浏览器扩展轮询同步并注入 CSS 隐藏。"""
            if not isinstance(body, dict):
                body = {}
            raw_domain = body.get("domain")
            if not raw_domain:
                raw_domain = body.get("url")
            domain = normalize_cosmetic_domain(raw_domain)
            if not domain:
                return self._send_json({
                    "error": "无法识别的站点域名（示例：jable.tv、https://jable.tv/xxx 或 *）"
                }, 400)
            selector = validate_cosmetic_selector(body.get("selector"))
            if not selector:
                return self._send_json({
                    "error": "CSS 选择器为空或包含不支持的字符（不能含 { } ; < 或换行）"
                }, 400)
            conn = self._conn()
            try:
                rule, added = storage.add_cosmetic_rule(conn, domain, selector)
            finally:
                conn.close()
            message = (
                f"已添加元素移除规则：{domain}  {selector}"
                if added else f"规则已存在：{domain}  {selector}"
            )
            return self._send_json({
                "ok": True, "added": added, "rule": rule, "message": message,
            })

        def _delete_cosmetic(self, raw_id):
            try:
                rid = int(raw_id)
            except (TypeError, ValueError):
                return self._send_json({"error": "缺少规则 id"}, 400)
            conn = self._conn()
            try:
                deleted = storage.delete_cosmetic_rule(conn, rid)
            finally:
                conn.close()
            return self._send_json({
                "ok": True, "deleted": deleted,
                "message": "已删除元素移除规则" if deleted else "规则不存在或已删除",
            })

        # -- DELETE
        def do_DELETE(self):  # noqa: N802
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                if parsed.path == "/api/cosmetic":
                    return self._delete_cosmetic(qs.get("id", [""])[0])
                return self._send_json({"error": "not found"}, 404)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                return self._send_json({"error": str(exc)}, 500)

        def _decide(self, body: Dict):
            try:
                cid = int(body.get("id"))
            except (TypeError, ValueError):
                return self._send_json({"error": "缺少候选 id"}, 400)
            action = body.get("action")
            if action not in ("block", "dismiss"):
                return self._send_json({"error": "未知操作"}, 400)

            conn = self._conn()
            try:
                row = storage.get_candidate(conn, cid)
                if row is None:
                    return self._send_json({"error": "候选不存在"}, 404)
                host = row["hostname"]
                allow = action == "dismiss"
                append_user_rule(config.rules_dir(), host, allow=allow)
                storage.set_candidate_status(conn, cid, "dismissed" if allow else "blocked")
            finally:
                conn.close()

            ctx["rule_store"].reload()
            return self._send_json({
                "ok": True,
                "hostname": host,
                "action": action,
                "message": f"已{'放行并加入白名单' if allow else '加入拦截规则'}：{host}",
            })

        def _scan(self):
            lock: threading.Lock = ctx["scan_lock"]
            if not lock.acquire(blocking=False):
                return self._send_json({"ok": False, "error": "已有扫描在进行中"}, 409)
            try:
                cands = analyzer.run_scan(
                    ctx["db_path"],
                    ctx["rule_store"].rules,
                    ctx["model_path"],
                    config.rules_dir(),
                    hours=ctx["scan_hours"],
                    threshold=ctx["threshold"],
                )
                auto_blocked = [c["hostname"] for c in cands if c.get("auto_blocked")]
                if auto_blocked:
                    ctx["rule_store"].reload()
                ctx["runtime"].last_scan = time.time()
                ctx["runtime"].last_scan_source = "manual"
                ctx["runtime"].last_candidates = len(cands)
            finally:
                lock.release()
            return self._send_json({
                "ok": True,
                "count": len(cands),
                "auto_blocked": auto_blocked,
                "auto_blocked_count": len(auto_blocked),
            })

    return Handler


def start_ui(host: str, port: int, ctx: Dict) -> ThreadingHTTPServer:
    """后台线程启动控制台，返回 httpd（调用方负责 shutdown）。"""
    httpd = ThreadingHTTPServer((host, port), make_handler(ctx))
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, name="adsentry-ui", daemon=True)
    thread.start()
    return httpd