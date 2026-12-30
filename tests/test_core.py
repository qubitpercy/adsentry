"""核心逻辑单元测试：python3 -m unittest discover -s tests -v"""

import asyncio
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 用临时目录作为 ADSENTRY_HOME，避免污染真实数据
TMP_HOME = Path(tempfile.mkdtemp(prefix="adsentry-test-"))
shutil.copytree(ROOT / "data" / "rules", TMP_HOME / "rules")
os.environ["ADSENTRY_HOME"] = str(TMP_HOME)

from adsentry import config, storage  # noqa: E402
from adsentry.rules import (  # noqa: E402
    RuleSet,
    RuleStore,
    append_user_rule,
    domain_from_url_input,
    load_rules_from_dir,
    parse_filter_line,
)
from adsentry.dnsserver import (  # noqa: E402
    DNSProxy,
    build_query,
    build_response,
    parse_question,
    parse_response,
)
from adsentry.ai.features import extract, registrable_domain, split_domain  # noqa: E402
from adsentry.ai.model import LogisticModel  # noqa: E402
from adsentry.ai import analyzer  # noqa: E402
from adsentry.runtime import Runtime  # noqa: E402


class RuleTests(unittest.TestCase):
    def test_parse_filter_line(self):
        self.assertEqual(parse_filter_line("||ads.example.com^"), ("ads.example.com", False))
        self.assertEqual(parse_filter_line("@@||ok.example.com^"), ("ok.example.com", True))
        self.assertEqual(parse_filter_line("ads.example.com"), ("ads.example.com", False))
        self.assertEqual(parse_filter_line("0.0.0.0 ads.example.com"), ("ads.example.com", False))
        self.assertEqual(parse_filter_line("0.0.0.0 ads.example.com # comment"), ("ads.example.com", False))
        self.assertEqual(parse_filter_line("||ads.example.com^$important"), ("ads.example.com", False))
        self.assertIsNone(parse_filter_line(""))
        self.assertIsNone(parse_filter_line("! comment"))
        self.assertIsNone(parse_filter_line("# comment"))
        self.assertIsNone(parse_filter_line("[Adblock Plus 2.0]"))
        self.assertIsNone(parse_filter_line("|https://example.com/ad.js"))
        self.assertIsNone(parse_filter_line("example.com##.banner"))
        self.assertIsNone(parse_filter_line("/ad[0-9]+/"))

    def test_suffix_and_allow_priority(self):
        rs = RuleSet()
        self.assertTrue(rs.add_rule("ads.example.com", False, "测试"))
        self.assertEqual(rs.match("ads.example.com").action, "block")
        self.assertEqual(rs.match("a.b.ads.example.com").action, "block")
        self.assertEqual(rs.match("ADS.EXAMPLE.COM.").action, "block")
        self.assertEqual(rs.match("example.com").action, "none")
        self.assertEqual(rs.match("notads.example.com").action, "none")

        rs.add_rule("ok.ads.example.com", True, "测试")
        self.assertEqual(rs.match("ok.ads.example.com").action, "allow")
        self.assertEqual(rs.match("sub.ok.ads.example.com").action, "allow")
        self.assertEqual(rs.match("ads.example.com").action, "block")

    def test_wildcard(self):
        rs = RuleSet()
        rs.add_rule("*.tracker.net", False, "测试")
        self.assertEqual(rs.match("a.tracker.net").action, "block")
        self.assertEqual(rs.match("a.b.tracker.net").action, "block")
        self.assertEqual(rs.match("tracker.net").action, "none")

    def test_domain_from_url_input(self):
        cases = {
            "https://ad.example.com/banner?x=1#frag": "ad.example.com",
            "http://user:pw@Ad.Example.COM:8080/path": "ad.example.com",
            "ad.example.com": "ad.example.com",
            "ads.example.com/path?x=1": "ads.example.com",
            "*.tracker.example.net": "tracker.example.net",
            "||ads.example.com^": "ads.example.com",
            "https://例子.测试/路径": "xn--fsqu00a.xn--0zwm56d",
        }
        for raw, want in cases.items():
            self.assertEqual(domain_from_url_input(raw), want, raw)
        for bad in ("", "   ", "not a domain", "http://", "http://localhost",
                    "http://-bad.com", "http://a..com"):
            self.assertIsNone(domain_from_url_input(bad), bad)

    def test_load_dir_and_user_rule(self):
        rs = load_rules_from_dir(config.rules_dir())
        self.assertEqual(rs.match("pos.baidu.com").action, "block")
        self.assertEqual(rs.match("sub.pos.baidu.com").action, "block")
        self.assertEqual(rs.match("www.baidu.com").action, "none")
        before = rs.total_rules()
        append_user_rule(config.rules_dir(), "new-ad.example.net", allow=False)
        append_user_rule(config.rules_dir(), "ok.example.net", allow=True)
        rs2 = load_rules_from_dir(config.rules_dir())
        self.assertEqual(rs2.total_rules(), before + 2)
        self.assertEqual(rs2.match("new-ad.example.net").action, "block")
        self.assertEqual(rs2.match("ok.example.net").action, "allow")


class WeChatRuleTests(unittest.TestCase):
    """微信专项规则：朋友圈/公众号广告素材域名要拦，正常内容域名要放行。"""

    def setUp(self):
        self.rs = load_rules_from_dir(config.rules_dir())

    def test_wechat_ad_hosts_blocked(self):
        for host in ("wxs.qq.com", "wxa.wxs.qq.com", "wximg.wxs.qq.com", "wxsmw.wxs.qq.com",
                     "wxsnsdy.wxs.qq.com", "wxsnsdythumb.wxs.qq.com",
                     "wxsnsad.tc.qq.com", "wxsnsdy.tc.qq.com", "wxsnsdy.video.qq.com",
                     "wxsmsdy.video.qq.com", "vweixinthumb.tc.qq.com",
                     "ad.weixin.qq.com", "ad.wx.com"):
            m = self.rs.match(host)
            self.assertEqual(m.action, "block", host)
        # 来源应标记为「微信广告」，控制台/日志里能看出来自微信专项规则
        self.assertEqual(self.rs.match("wxa.wxs.qq.com").source, "微信广告")
        self.assertEqual(self.rs.match("wxa.wxs.qq.com").rule, "wxs.qq.com")

    def test_wechat_content_hosts_not_blocked(self):
        for host in ("mp.weixin.qq.com", "channels.weixin.qq.com", "res.wx.qq.com",
                     "mmbiz.qpic.cn", "mpvideo.qpic.cn", "weixin.qq.com", "wx.qq.com"):
            m = self.rs.match(host)
            self.assertEqual(m.action, "none", f"{host} -> {m}")

    def test_user_allow_overrides_wechat_rule(self):
        self.rs.add_rule("safe.wxs.qq.com", True, "测试")
        self.assertEqual(self.rs.match("safe.wxs.qq.com").action, "allow")
        self.assertEqual(self.rs.match("wxa.wxs.qq.com").action, "block")


class FilterSwitchTests(unittest.TestCase):
    """过滤总开关：settings 表持久化，跨连接（控制台 / CLI / DNS 服务）立即可见。"""

    def setUp(self):
        self.db = Path(tempfile.mkdtemp(prefix="adsentry-filter-")) / "switch.db"
        self.conn = storage.open_db(self.db)
        storage.init_db(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_default_on_and_toggle(self):
        self.assertTrue(storage.filter_enabled(self.conn))
        storage.set_filter_enabled(self.conn, False)
        self.assertFalse(storage.filter_enabled(self.conn))
        # 另一个连接（模拟 CLI / 控制台 / DNS 进程各自打开连接）也能立刻看到
        conn2 = storage.open_db(self.db)
        try:
            self.assertFalse(storage.filter_enabled(conn2))
            storage.set_filter_enabled(conn2, True)
        finally:
            conn2.close()
        self.assertTrue(storage.filter_enabled(self.conn))

    def test_auto_block_settings_defaults(self):
        self.assertTrue(storage.auto_block_enabled(self.conn))
        self.assertAlmostEqual(storage.auto_block_threshold(self.conn, 0.95), 0.95)
        storage.set_auto_block_enabled(self.conn, False)
        storage.set_auto_block_threshold(self.conn, 0.8)
        self.assertFalse(storage.auto_block_enabled(self.conn))
        self.assertAlmostEqual(storage.auto_block_threshold(self.conn, 0.95), 0.8)
        storage.set_setting(self.conn, storage.AUTO_BLOCK_THRESHOLD_KEY, "not-a-number")
        self.assertAlmostEqual(storage.auto_block_threshold(self.conn, 0.95), 0.95)


class WebFilterApiTests(unittest.TestCase):
    """控制台 API：/api/status 带开关状态，POST /api/filter 切换。"""

    def test_status_and_toggle_api(self):
        import json
        import threading
        import urllib.request
        from adsentry.webui import start_ui

        db = Path(tempfile.mkdtemp(prefix="adsentry-ui-")) / "ui.db"
        conn = storage.open_db(db)
        storage.init_db(conn)
        conn.close()
        ctx = {
            "db_path": db,
            "rule_store": RuleStore(config.rules_dir()),
            "runtime": Runtime(),
            "model_path": TMP_HOME / "no-such-model.json",
            "threshold": 0.55,
            "scan_hours": 24,
            "scan_lock": threading.Lock(),
        }
        httpd = start_ui("127.0.0.1", 0, ctx)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            with urllib.request.urlopen(base + "/api/status") as r:
                st = json.loads(r.read().decode("utf-8"))
            self.assertTrue(st["filter_enabled"])
            # 自动扫描状态字段（供控制台显示「上次自动/手动扫描」）
            self.assertEqual(st["scan_interval"], 0)
            self.assertEqual(st["last_scan_source"], "")
            self.assertIsNone(st["last_scan"])

            req = urllib.request.Request(
                base + "/api/filter",
                data=json.dumps({"enabled": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as r:
                res = json.loads(r.read().decode("utf-8"))
            self.assertTrue(res["ok"])
            self.assertFalse(res["filter_enabled"])

            with urllib.request.urlopen(base + "/api/status") as r:
                st2 = json.loads(r.read().decode("utf-8"))
            self.assertFalse(st2["filter_enabled"])

            req = urllib.request.Request(
                base + "/api/filter",
                data=json.dumps({"enabled": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as r:
                res2 = json.loads(r.read().decode("utf-8"))
            self.assertTrue(res2["filter_enabled"])
        finally:
            httpd.shutdown()
            httpd.server_close()


class WebManualRuleApiTests(unittest.TestCase):
    """控制台 API：POST /api/rules 手动添加过滤网址，提取域名、写 user_block.txt 并热加载。"""

    def setUp(self):
        import threading
        import urllib.error
        import urllib.request
        from adsentry.webui import start_ui

        self.tmp_home = Path(tempfile.mkdtemp(prefix="adsentry-manual-"))
        shutil.copytree(ROOT / "data" / "rules", self.tmp_home / "rules")
        shutil.copyfile(ROOT / "data" / "model.json", self.tmp_home / "model.json")
        # 用干净的模板，避免受真实用户规则影响
        (self.tmp_home / "rules" / "user_block.txt").write_text("# 用户拦截规则\n", encoding="utf-8")
        (self.tmp_home / "rules" / "user_allow.txt").write_text("# 用户放行规则\n", encoding="utf-8")
        self.old_home = os.environ.get("ADSENTRY_HOME")
        os.environ["ADSENTRY_HOME"] = str(self.tmp_home)
        self.addCleanup(self._restore_home)

        conn = storage.open_db(config.db_path())
        storage.init_db(conn)
        conn.close()
        self.ctx = {
            "db_path": config.db_path(),
            "rule_store": RuleStore(config.rules_dir()),
            "runtime": Runtime(),
            "model_path": self.tmp_home / "model.json",
            "threshold": 0.55,
            "scan_hours": 24,
            "scan_lock": threading.Lock(),
        }
        self.httpd = start_ui("127.0.0.1", 0, self.ctx)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.addCleanup(self._stop_ui)

    def _restore_home(self):
        if self.old_home is None:
            os.environ.pop("ADSENTRY_HOME", None)
        else:
            os.environ["ADSENTRY_HOME"] = self.old_home
        shutil.rmtree(self.tmp_home, ignore_errors=True)

    def _stop_ui(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def _post(self, path, payload):
        import json
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8"))
            finally:
                e.close()

    def _status(self):
        import json
        import urllib.request

        with urllib.request.urlopen(self.base + "/api/status") as r:
            return json.loads(r.read().decode("utf-8"))

    def _get(self, path):
        import json
        import urllib.request

        with urllib.request.urlopen(self.base + path) as r:
            return r.status, json.loads(r.read().decode("utf-8"))

    def _delete(self, path):
        import json
        import urllib.error
        import urllib.request

        req = urllib.request.Request(self.base + path, method="DELETE")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8"))
            finally:
                e.close()

    def test_add_url_extracts_domain_and_reloads(self):
        status, res = self._post("/api/rules", {
            "url": "https://Ad.Manual-Test.Example.com:8443/banner/42?utm=1",
        })
        self.assertEqual(status, 200, res)
        self.assertTrue(res["ok"])
        self.assertTrue(res["added"])
        self.assertEqual(res["domain"], "ad.manual-test.example.com")

        rs = self.ctx["rule_store"].rules
        m = rs.match("ad.manual-test.example.com")
        self.assertEqual(m.action, "block")
        self.assertEqual(m.source, "用户拦截")
        self.assertEqual(rs.match("x.ad.manual-test.example.com").action, "block")
        block_file = (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8")
        self.assertIn("||ad.manual-test.example.com^", block_file)
        self.assertEqual(self._status()["rules_by_source"].get("用户拦截"), 1)

        # 重复添加同一域名（即使换了完整 URL）：不重复写规则
        status2, res2 = self._post("/api/rules", {"url": "https://ad.manual-test.example.com/other?x=2"})
        self.assertEqual(status2, 200, res2)
        self.assertFalse(res2["added"])
        self.assertEqual(self._status()["rules_by_source"].get("用户拦截"), 1)

        # 重新打开一个 RuleStore 也能读到（已落盘）
        self.assertEqual(load_rules_from_dir(config.rules_dir()).match("ad.manual-test.example.com").action, "block")

    def test_reject_invalid_and_allow_conflict(self):
        status, res = self._post("/api/rules", {"url": ""})
        self.assertEqual(status, 400)
        self.assertIn("error", res)

        status, res = self._post("/api/rules", {"url": "not a domain"})
        self.assertEqual(status, 400)
        self.assertIn("error", res)

        append_user_rule(config.rules_dir(), "allowed.manual.example.com", allow=True)
        self.ctx["rule_store"].reload()
        status, res = self._post("/api/rules", {"url": "https://allowed.manual.example.com/x"})
        self.assertEqual(status, 409)
        self.assertIn("放行", res["error"])
        # 放行优先，冲突时不能偷偷写入拦截文件
        block_file = (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8")
        self.assertNotIn("allowed.manual.example.com", block_file)

    def test_wildcard_and_bare_domain_inputs(self):
        status, res = self._post("/api/rules", {"url": "*.track.manual.example.net"})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["domain"], "track.manual.example.net")
        self.assertEqual(self.ctx["rule_store"].rules.match("a.track.manual.example.net").action, "block")

        status, res = self._post("/api/rules", {"url": "bare.manual.example.org"})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["domain"], "bare.manual.example.org")
        self.assertEqual(self.ctx["rule_store"].rules.match("bare.manual.example.org").action, "block")

    def _allow(self, domain):
        conn = storage.open_db(self.ctx["db_path"])
        try:
            storage.insert_logs(conn, [{
                "ts": time.time(), "domain": domain, "qtype": "A", "client": "127.0.0.1",
                "action": "allowed", "rule": "", "source": "", "latency_ms": 1.0,
            }])
        finally:
            conn.close()

    def test_auto_block_toggle_and_scan(self):
        import json
        import urllib.request

        st = self._status()
        self.assertTrue(st["auto_block_enabled"])
        self.assertAlmostEqual(st["auto_block_threshold"], 0.95)

        self._allow("analytics.tiktok.com")
        status, res = self._post("/api/scan", {})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["auto_blocked"], ["analytics.tiktok.com"])
        self.assertEqual(res["auto_blocked_count"], 1)
        self.assertEqual(self.ctx["rule_store"].rules.match("analytics.tiktok.com").action, "block")
        self.assertIn("||analytics.tiktok.com^", (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8"))
        with urllib.request.urlopen(self.base + "/api/candidates?status=blocked") as r:
            blocked = json.loads(r.read().decode("utf-8"))["candidates"]
        self.assertIn("analytics.tiktok.com", [c["hostname"] for c in blocked])

        # 关闭自动拦截后，新候选只提示不写规则
        status, res = self._post("/api/auto-block", {"enabled": False})
        self.assertEqual(status, 200, res)
        self.assertFalse(res["auto_block_enabled"])
        self.assertFalse(self._status()["auto_block_enabled"])

        self._allow("app-measurement.com")
        status, res = self._post("/api/scan", {})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["auto_blocked_count"], 0)
        self.assertNotIn("app-measurement.com", (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8"))
        with urllib.request.urlopen(self.base + "/api/candidates?status=pending") as r:
            pending = json.loads(r.read().decode("utf-8"))["candidates"]
        self.assertIn("app-measurement.com", [c["hostname"] for c in pending])

        # 阈值校验与设置
        status, res = self._post("/api/auto-block", {"enabled": True, "threshold": 2})
        self.assertEqual(status, 400)
        status, res = self._post("/api/auto-block", {"enabled": True, "threshold": 0.9})
        self.assertEqual(status, 200, res)
        self.assertTrue(res["auto_block_enabled"])
        self.assertAlmostEqual(res["auto_block_threshold"], 0.9)

    def test_cosmetic_api_crud_and_validation(self):
        status, res = self._get("/api/cosmetic")
        self.assertEqual(status, 200)
        self.assertEqual(res["rules"], [])
        self.assertEqual(res["count"], 0)
        self.assertEqual(self._status()["cosmetic_rules_total"], 0)

        # 站点输入兼容完整 URL / www.，自动规范化
        status, res = self._post("/api/cosmetic", {
            "domain": "https://www.Jable.TV/video/123", "selector": "div.ad-banner > .inner",
        })
        self.assertEqual(status, 200, res)
        self.assertTrue(res["ok"])
        self.assertTrue(res["added"])
        self.assertEqual(res["rule"]["domain"], "jable.tv")
        self.assertEqual(res["rule"]["selector"], "div.ad-banner > .inner")
        rid = res["rule"]["id"]

        # 重复规则不重复写入
        status, res2 = self._post("/api/cosmetic", {"domain": "jable.tv", "selector": "div.ad-banner > .inner"})
        self.assertEqual(status, 200, res2)
        self.assertFalse(res2["added"])
        self.assertEqual(res2["rule"]["id"], rid)

        # 所有站点通配 + 复杂合法选择器
        status, res = self._post("/api/cosmetic", {"domain": "*", "selector": "iframe[id^='ad-']"})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["rule"]["domain"], "*")
        rid2 = res["rule"]["id"]

        status, data = self._get("/api/cosmetic")
        self.assertEqual(status, 200)
        self.assertEqual(data["count"], 2)
        self.assertEqual([r["selector"] for r in data["rules"]],
                         ["iframe[id^='ad-']", "div.ad-banner > .inner"])
        self.assertEqual(self._status()["cosmetic_rules_total"], 2)

        # 非法输入
        for payload in (
            {"domain": "jable.tv", "selector": ""},
            {"domain": "jable.tv", "selector": ".ad { color:red }"},
            {"domain": "jable.tv", "selector": ".ad; display:none"},
            {"domain": "jable.tv", "selector": "@media screen { .ad }"},
            {"domain": "jable.tv", "selector": "a" * 1001},
            {"domain": "not a domain", "selector": ".ad"},
            {"domain": "", "selector": ".ad"},
        ):
            status, err = self._post("/api/cosmetic", payload)
            self.assertEqual(status, 400, payload)
            self.assertIn("error", err)

        # 删除：POST 与 DELETE 都可用
        status, del1 = self._post("/api/cosmetic/delete", {"id": rid})
        self.assertEqual(status, 200, del1)
        self.assertTrue(del1["deleted"])
        status, del2 = self._post("/api/cosmetic/delete", {"id": rid})
        self.assertEqual(status, 200, del2)
        self.assertFalse(del2["deleted"])
        status, del3 = self._delete(f"/api/cosmetic?id={rid2}")
        self.assertEqual(status, 200, del3)
        self.assertTrue(del3["deleted"])
        status, bad = self._post("/api/cosmetic/delete", {"id": "abc"})
        self.assertEqual(status, 400, bad)
        self.assertEqual(self._get("/api/cosmetic")[1]["count"], 0)


class AutoBlockRunScanTests(unittest.TestCase):
    """run_scan 级测试：高分自动写入并标记 blocked，低分保持 pending；关闭开关后只提示。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="adsentry-autoscan-"))
        shutil.copytree(ROOT / "data" / "rules", self.tmp / "rules")
        shutil.copyfile(ROOT / "data" / "model.json", self.tmp / "model.json")
        (self.tmp / "rules" / "user_block.txt").write_text("# 用户拦截规则\n", encoding="utf-8")
        (self.tmp / "rules" / "user_allow.txt").write_text("# 用户放行规则\n", encoding="utf-8")
        self.old_home = os.environ.get("ADSENTRY_HOME")
        os.environ["ADSENTRY_HOME"] = str(self.tmp)
        self.addCleanup(self._restore)
        self.db = self.tmp / "adsentry.db"
        conn = storage.open_db(self.db)
        storage.init_db(conn)
        conn.close()
        self.store = RuleStore(config.rules_dir())

    def _restore(self):
        if self.old_home is None:
            os.environ.pop("ADSENTRY_HOME", None)
        else:
            os.environ["ADSENTRY_HOME"] = self.old_home
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _allow(self, domain):
        conn = storage.open_db(self.db)
        try:
            storage.insert_logs(conn, [{
                "ts": time.time(), "domain": domain, "qtype": "A", "client": "127.0.0.1",
                "action": "allowed", "rule": "", "source": "", "latency_ms": 1.0,
            }])
        finally:
            conn.close()

    def _scan(self):
        return analyzer.run_scan(
            self.db, self.store.rules, self.tmp / "model.json", config.rules_dir(),
            hours=24, threshold=0.55, top=25,
        )

    def test_high_score_auto_blocked_low_score_pending(self):
        self._allow("analytics.tiktok.com")
        self._allow("smartpop.example.com")
        cands = self._scan()
        by_host = {c["hostname"]: c for c in cands}
        self.assertIn("analytics.tiktok.com", by_host)
        self.assertTrue(by_host["analytics.tiktok.com"].get("auto_blocked"))
        self.assertIn("smartpop.example.com", by_host)
        self.assertFalse(by_host["smartpop.example.com"].get("auto_blocked"))

        block_file = (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8")
        self.assertIn("||analytics.tiktok.com^", block_file)
        self.assertNotIn("smartpop.example.com", block_file)

        self.store.reload()
        self.assertEqual(self.store.rules.match("analytics.tiktok.com").action, "block")
        self.assertEqual(self.store.rules.match("smartpop.example.com").action, "none")

        conn = storage.open_db(self.db)
        try:
            status = {r["hostname"]: r["status"] for r in conn.execute("SELECT hostname, status FROM candidates")}
        finally:
            conn.close()
        self.assertEqual(status["analytics.tiktok.com"], "blocked")
        self.assertEqual(status["smartpop.example.com"], "pending")

    def test_auto_block_disabled_keeps_pending(self):
        conn = storage.open_db(self.db)
        try:
            storage.set_auto_block_enabled(conn, False)
        finally:
            conn.close()
        self._allow("app-measurement.com")
        cands = self._scan()
        self.assertTrue(any(c["hostname"] == "app-measurement.com" for c in cands))
        self.assertFalse(any(c.get("auto_blocked") for c in cands))
        self.assertNotIn("app-measurement.com", (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8"))

    def test_custom_threshold(self):
        conn = storage.open_db(self.db)
        try:
            storage.set_auto_block_threshold(conn, 0.70)
        finally:
            conn.close()
        self._allow("smartpop.example.com")
        cands = self._scan()
        self.assertTrue(cands[0].get("auto_blocked"))
        self.assertIn("smartpop.example.com", (config.rules_dir() / "user_block.txt").read_text(encoding="utf-8"))


class DnsTests(unittest.TestCase):
    def test_build_query_and_parse_question(self):
        pkt = build_query("pos.baidu.com", 1, tid=0x1234)
        qname, qtype, qclass, qend = parse_question(pkt)
        self.assertEqual(qname, "pos.baidu.com")
        self.assertEqual((qtype, qclass), (1, 1))
        self.assertEqual(qend, len(pkt))

    def test_blocked_response_a(self):
        pkt = build_query("pos.baidu.com", 1, tid=0xBEEF)
        _q, qtype, _c, qend = parse_question(pkt)
        resp = build_response(pkt, qend, qtype, 0, "0.0.0.0")
        parsed = parse_response(resp)
        self.assertEqual(parsed["id"], 0xBEEF)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(len(parsed["answers"]), 1)
        self.assertEqual(parsed["answers"][0]["type"], "A")
        self.assertEqual(parsed["answers"][0]["data"], "0.0.0.0")
        # 应答里的问题区应原样回显
        self.assertEqual(resp[12:qend], pkt[12:qend])

    def test_blocked_response_aaaa(self):
        pkt = build_query("pos.baidu.com", 28, tid=1)
        _q, qtype, _c, qend = parse_question(pkt)
        parsed = parse_response(build_response(pkt, qend, qtype, 0, "::"))
        self.assertEqual(parsed["answers"][0]["type"], "AAAA")
        self.assertEqual(parsed["answers"][0]["data"], "::")

    def test_blocked_response_https_type(self):
        pkt = build_query("pos.baidu.com", 65, tid=2)
        _q, qtype, _c, qend = parse_question(pkt)
        parsed = parse_response(build_response(pkt, qend, qtype, 0, "0.0.0.0"))
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["answers"], [])

    def test_malformed_packet_raises(self):
        with self.assertRaises(ValueError):
            parse_question(b"\x00" * 5)
        with self.assertRaises(ValueError):
            parse_question(struct.pack("!HHHHHH", 1, 0, 0, 0, 0, 0))


class DNSProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_block_query_and_graceful_stop(self):
        """起一个真实 UDP 服务（随机端口）→ 发拦截查询 → 优雅停止 → 日志已落库。"""
        db = Path(tempfile.mkdtemp(prefix="adsentry-proxy-")) / "proxy.db"
        store = RuleStore(config.rules_dir())
        proxy = DNSProxy("127.0.0.1", 0, store, ["223.5.5.5"], db, upstream_timeout=0.5)
        await proxy.start()
        loop = asyncio.get_running_loop()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            try:
                sock.sendto(build_query("pos.baidu.com", 1), ("127.0.0.1", proxy.bound_port))
                # 阻塞 recvfrom 放到线程里，避免卡住同线程的 DNS 事件循环
                data, _addr = await asyncio.wait_for(loop.run_in_executor(None, sock.recvfrom, 4096), 3)
            finally:
                sock.close()
            parsed = parse_response(data)
            self.assertEqual(parsed["answers"][0]["data"], "0.0.0.0")
            await asyncio.sleep(0.4)  # 等异步日志批量写入
        finally:
            await proxy.stop()
        conn = storage.open_db(db)
        try:
            rows = storage.query_logs(conn, limit=10)
        finally:
            conn.close()
        self.assertTrue(any(r["domain"] == "pos.baidu.com" and r["action"] == "blocked" for r in rows))

    async def test_filter_switch_off_forwards_without_blocking(self):
        """过滤开关关闭后，本该被拦的域名不再返回 0.0.0.0（改为转发上游），日志标记「过滤关闭」；再打开恢复拦截。"""
        db = Path(tempfile.mkdtemp(prefix="adsentry-proxy-sw-")) / "proxy.db"
        store = RuleStore(config.rules_dir())
        # 上游故意用本机没有 DNS 监听的 127.0.0.1：关闭过滤后转发失败 → SERVFAIL，绝不会是 0.0.0.0
        proxy = DNSProxy("127.0.0.1", 0, store, ["127.0.0.1"], db, upstream_timeout=0.3)
        await proxy.start()
        loop = asyncio.get_running_loop()

        async def ask(domain):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            try:
                sock.sendto(build_query(domain, 1), ("127.0.0.1", proxy.bound_port))
                data, _addr = await asyncio.wait_for(loop.run_in_executor(None, sock.recvfrom, 4096), 3)
            finally:
                sock.close()
            return parse_response(data)

        def flip(enabled):
            conn = storage.open_db(db)
            try:
                storage.set_filter_enabled(conn, enabled)
            finally:
                conn.close()

        try:
            r1 = await ask("wxa.wxs.qq.com")
            self.assertEqual(r1["answers"][0]["data"], "0.0.0.0")

            flip(False)  # 相当于控制台点开关 / CLI filter off
            r2 = await ask("wxa.wxs.qq.com")
            self.assertNotIn("0.0.0.0", [a["data"] for a in r2["answers"]])
            self.assertEqual(r2["rcode"], 2)  # 上游不可达 → SERVFAIL，说明确实走了转发

            flip(True)
            r3 = await ask("wxa.wxs.qq.com")
            self.assertEqual(r3["answers"][0]["data"], "0.0.0.0")
            await asyncio.sleep(0.4)  # 等异步日志写入
        finally:
            await proxy.stop()

        conn = storage.open_db(db)
        try:
            rows = [r for r in storage.query_logs(conn, limit=20) if r["domain"] == "wxa.wxs.qq.com"]
        finally:
            conn.close()
        self.assertEqual(len([r for r in rows if r["action"] == "blocked"]), 2)
        self.assertEqual(len([r for r in rows if r["source"] == "过滤关闭"]), 1)


class FeatureTests(unittest.TestCase):
    def test_split_and_registrable(self):
        self.assertEqual(split_domain("a.b.ad-cdn.com.cn"), ("ad-cdn", ["a", "b"], "com.cn"))
        self.assertEqual(split_domain("ads.example.com"), ("example", ["ads"], "com"))
        self.assertEqual(registrable_domain("a.b.ads.example.com.cn"), "example.com.cn")
        self.assertEqual(registrable_domain("pixel.wp.com"), "wp.com")

    def test_extract_features(self):
        f = extract("analytics.tiktok.com")
        self.assertIn("kw:analytic", f)
        self.assertIn("depth:1", f)
        self.assertIn("g:ana", f)
        f2 = extract("a1b2c3d4e5f6g7.xyz")
        self.assertIn("digits:high", f2)
        self.assertIn("tld:xyz", f2)


class ModelTests(unittest.TestCase):
    def _samples(self):
        pos = ["ad.track-demo.com", "track.ad-demo.com", "pixel.adserver-demo.net",
               "ads.click-demo.net", "analytics.stat-demo.io", "adx.promo-demo.org"]
        neg = ["www.baidu.com", "www.zhihu.com", "mail.qq.com", "www.google.com",
               "github.com", "www.bilibili.com"]
        return [(extract(d), 1) for d in pos] + [(extract(d), 0) for d in neg]

    def test_train_and_predict(self):
        model = LogisticModel.train(self._samples(), epochs=30, seed=1)
        p_pos = model.predict(extract("track.ad-demo.com"))
        p_neg = model.predict(extract("www.baidu.com"))
        self.assertGreater(p_pos, 0.6)
        self.assertLess(p_neg, 0.4)
        self.assertGreater(p_pos, p_neg)

    def test_save_load_roundtrip(self):
        model = LogisticModel.train(self._samples(), epochs=5, seed=1)
        path = TMP_HOME / "model-test.json"
        model.save(path)
        loaded = LogisticModel.load(path)
        feats = extract("track.ad-demo.com")
        self.assertAlmostEqual(model.predict(feats), loaded.predict(feats), places=9)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(tempfile.mkdtemp(prefix="adsentry-db-")) / "test.db"
        self.conn = storage.open_db(self.db)
        storage.init_db(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_logs_and_summary(self):
        now = time.time()
        rows = [
            {"ts": now, "domain": "pos.baidu.com", "qtype": "A", "client": "127.0.0.1",
             "action": "blocked", "rule": "pos.baidu.com", "source": "内置规则", "latency_ms": 1.2},
            {"ts": now, "domain": "www.baidu.com", "qtype": "A", "client": "127.0.0.1",
             "action": "allowed", "rule": "", "source": "", "latency_ms": 30.0},
        ]
        storage.insert_logs(self.conn, rows)
        s = storage.summary(self.conn, now=now)
        self.assertEqual(s["today_total"], 2)
        self.assertEqual(s["today_blocked"], 1)
        self.assertEqual(s["all_total"], 2)
        self.assertEqual(sum(h["total"] for h in s["hourly"]), 2)
        self.assertEqual(storage.query_logs(self.conn, action="blocked")[0]["domain"], "pos.baidu.com")
        self.assertEqual(len(storage.query_logs(self.conn, q="baidu")), 2)

    def test_candidates_flow(self):
        cid = storage.upsert_candidate(self.conn, "analytics.tiktok.com", 3, 0.9, ["理由"], now=1.0)
        cid2 = storage.upsert_candidate(self.conn, "analytics.tiktok.com", 5, 0.95, ["新理由"], now=2.0)
        self.assertEqual(cid, cid2)
        row = storage.get_candidate(self.conn, cid)
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["hits"], 5)
        self.assertEqual(row["reasons"], ["新理由"])
        storage.set_candidate_status(self.conn, cid, "blocked")
        # 已结案的候选不再被扫描结果覆盖状态
        storage.upsert_candidate(self.conn, "analytics.tiktok.com", 6, 0.96, ["x"], now=3.0)
        self.assertEqual(storage.get_candidate(self.conn, cid)["status"], "blocked")
        self.assertEqual(storage.candidate_counts(self.conn)["blocked"], 1)
        self.assertEqual(storage.list_candidates(self.conn, status="pending"), [])

    def test_cosmetic_rules_crud(self):
        self.assertEqual(storage.count_cosmetic_rules(self.conn), 0)
        rule, added = storage.add_cosmetic_rule(self.conn, "jable.tv", ".ad-banner", now=100.0)
        self.assertTrue(added)
        self.assertEqual(rule["domain"], "jable.tv")
        self.assertEqual(rule["selector"], ".ad-banner")
        self.assertAlmostEqual(rule["created_at"], 100.0)
        same, added2 = storage.add_cosmetic_rule(self.conn, "jable.tv", ".ad-banner")
        self.assertFalse(added2)
        self.assertEqual(same["id"], rule["id"])
        rule2, added3 = storage.add_cosmetic_rule(self.conn, "*", "#popup > .x")
        self.assertTrue(added3)
        self.assertEqual(storage.count_cosmetic_rules(self.conn), 2)
        rows = storage.list_cosmetic_rules(self.conn)
        self.assertEqual([r["id"] for r in rows], [rule2["id"], rule["id"]])
        self.assertTrue(storage.delete_cosmetic_rule(self.conn, rule["id"]))
        self.assertFalse(storage.delete_cosmetic_rule(self.conn, rule["id"]))
        self.assertEqual(storage.count_cosmetic_rules(self.conn), 1)


class EndToEndAnalyzeTests(unittest.TestCase):
    """用真实规则库+常见站点训练模型，验证 AI 能把漏网的追踪域名挑出来。"""

    @classmethod
    def setUpClass(cls):
        cls.store_rules = load_rules_from_dir(config.rules_dir())
        cls.model = analyzer.ensure_model(
            cls.store_rules, config.rules_dir(), config.model_path(), force=True, epochs=12
        )
        cls.conn = storage.open_db(config.db_path())
        storage.init_db(cls.conn)

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    def test_analyze_finds_missed_trackers(self):
        now = time.time()
        rows = []
        allowed_hosts = [
            ("analytics.tiktok.com", 4),
            ("pixel.wp.com", 3),
            ("stats.wp.com", 2),
            ("www.baidu.com", 8),
            ("mail.qq.com", 3),
            ("img.alicdn.com", 6),  # 正常站点的 CDN 子域，不应被误报
            ("mp.weixin.qq.com", 5),  # 微信内容域名（公众号文章），已知正常站点，不应被误报
        ]
        for host, n in allowed_hosts:
            for _ in range(n):
                rows.append({"ts": now - 60, "domain": host, "qtype": "A", "client": "127.0.0.1",
                             "action": "allowed", "rule": "", "source": "", "latency_ms": 20})
        # 已被规则拦截的不应进入候选
        rows.append({"ts": now - 60, "domain": "pos.baidu.com", "qtype": "A", "client": "127.0.0.1",
                     "action": "blocked", "rule": "pos.baidu.com", "source": "内置规则", "latency_ms": 1})
        storage.insert_logs(self.conn, rows)

        cands = analyzer.analyze_requests(
            self.conn,
            self.store_rules,
            self.model,
            analyzer.load_known_good(config.rules_dir()),
            hours=24,
            threshold=0.5,
            now=now,
        )
        hosts = {c["hostname"] for c in cands}
        self.assertIn("analytics.tiktok.com", hosts)
        self.assertIn("pixel.wp.com", hosts)
        self.assertNotIn("www.baidu.com", hosts)
        self.assertNotIn("img.alicdn.com", hosts)
        self.assertNotIn("pos.baidu.com", hosts)
        self.assertNotIn("mp.weixin.qq.com", hosts)
        for c in cands:
            self.assertTrue(c["reasons"])
            self.assertGreaterEqual(c["score"], 0.5)

    def test_runtime_defaults(self):
        rt = Runtime()
        self.assertFalse(rt.dns_running)
        self.assertIsNone(rt.last_scan)


if __name__ == "__main__":
    unittest.main()