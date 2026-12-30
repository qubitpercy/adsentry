"""AdSentry 命令行入口：python3 -m adsentry <command>"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import signal
import socket
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from . import __version__, config, storage
from .ai import analyzer, llm
from .ai.model import LogisticModel
from .dnsserver import QTYPE_CODES, DNSProxy, build_query, parse_response
from .rules import (
    RuleStore,
    append_user_rule,
    domain_from_url_input,
    load_rules_from_dir,
)
from .runtime import Runtime
from .webui import start_ui


# ---------------------------------------------------------------- 小工具

def _ensure_home() -> None:
    config.home().mkdir(parents=True, exist_ok=True)
    config.ensure_dirs()


def _open():
    _ensure_home()
    conn = storage.open_db(config.db_path())
    storage.init_db(conn)
    return conn


def _fmt_counts(counts) -> str:
    return "，".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))


def _human_time(ts: Optional[float]) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _make_ctx(store: RuleStore, runtime: Runtime, threshold: float, hours: int) -> dict:
    return {
        "db_path": config.db_path(),
        "rule_store": store,
        "runtime": runtime,
        "model_path": config.model_path(),
        "threshold": threshold,
        "scan_hours": hours,
        "scan_lock": threading.Lock(),
    }


# ---------------------------------------------------------------- serve

def cmd_serve(args) -> None:
    _ensure_home()
    store = RuleStore(config.rules_dir())
    ruleset = store.rules
    print(f"[·] 已加载规则 {ruleset.total_rules()} 条：{_fmt_counts(ruleset.counts)}")

    _open().close()
    model = analyzer.ensure_model(ruleset, config.rules_dir(), config.model_path())
    metrics = model.meta.get("metrics", {})
    print(
        f"[·] AI 模型就绪：词表 {len(model.weights)} 维"
        + (f"，验证集准确率 {metrics.get('accuracy', 0):.1%}" if metrics else "")
        + f"，判定阈值 {args.threshold}"
    )

    runtime = Runtime()
    runtime.upstreams = tuple(args.upstream or config.DEFAULT_UPSTREAMS)
    runtime.scan_interval = args.scan_interval

    httpd = None
    if args.ui:
        ctx = _make_ctx(store, runtime, args.threshold, args.hours)
        try:
            httpd = start_ui(args.host, args.ui, ctx)
            print(f"[✓] 控制台已启动：http://{args.host}:{args.ui}")
        except OSError as exc:
            print(f"[!] 控制台端口 {args.ui} 启动失败（{exc}），可用 --ui 0 关闭或换端口")

    try:
        asyncio.run(_serve_async(args, store, runtime))
    except KeyboardInterrupt:
        pass
    finally:
        if httpd is not None:
            httpd.shutdown()
        print("\n[·] 已停止")


async def _serve_async(args, store: RuleStore, runtime: Runtime) -> None:
    loop = asyncio.get_running_loop()
    upstreams = list(args.upstream or config.DEFAULT_UPSTREAMS)
    proxy = DNSProxy(args.host, args.port, store, upstreams, config.db_path())
    try:
        await proxy.start()
    except OSError as exc:
        print(f"[✗] 无法监听 {args.host}:{args.port}：{exc}")
        if args.port < 1024:
            print("    53 等特权端口需要 sudo，例如：sudo python3 -m adsentry serve --port 53 --ui 8787")
        else:
            print("    端口可能被占用，可以用 --port 换一个端口")
        return

    runtime.dns_running = True
    runtime.dns_host = args.host
    runtime.dns_port = args.port
    runtime.started_at = time.time()
    print(f"[✓] DNS 过滤服务已启动：udp://{args.host}:{args.port} → 上游 {', '.join(upstreams)}")
    print(f"    验证拦截：python3 -m adsentry query pos.baidu.com --port {args.port}")
    print(f"    接管系统 DNS 请先看 README 的「切换到系统 DNS」一节（脚本在 scripts/ 下）")
    print("[i] 按 Ctrl+C 停止")

    tasks: List[asyncio.Task] = []
    if args.scan_interval > 0:
        scan_task = loop.create_task(_scan_loop(args, store, runtime))
        tasks.append(scan_task)

        def _scan_done(t: asyncio.Task) -> None:
            """自动扫描循环如果意外退出（比如未捕获异常），至少留下一条日志。"""
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                print(f"[AI] 自动扫描循环异常退出：{exc!r}", flush=True)

        scan_task.add_done_callback(_scan_done)

    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass

    await stop.wait()
    for t in tasks:
        t.cancel()
    await proxy.stop()
    runtime.dns_running = False


async def _scan_loop(args, store: RuleStore, runtime: Runtime) -> None:
    while True:
        try:
            cands = await asyncio.to_thread(
                analyzer.run_scan,
                config.db_path(),
                store.rules,
                config.model_path(),
                config.rules_dir(),
                args.hours,
                args.threshold,
                25,
            )
            runtime.last_scan = time.time()
            runtime.last_scan_source = "auto"
            runtime.last_candidates = len(cands)
            auto_blocked = [c["hostname"] for c in cands if c.get("auto_blocked")]
            if auto_blocked:
                store.reload()
            stamp = datetime.now().strftime("%H:%M:%S")
            if cands:
                top = cands[0]
                auto_txt = f"，自动拦截 {len(auto_blocked)} 个" if auto_blocked else ""
                print(f"[AI] {stamp} 扫描最近 {args.hours}h 日志：{len(cands)} 个可疑候选{auto_txt}，"
                      f"最高分 {top['hostname']} ({top['score']:.2f})", flush=True)
                if auto_blocked:
                    print(f"[AI] {stamp} 已自动写入拦截规则：{', '.join(auto_blocked)}", flush=True)
            else:
                print(f"[AI] {stamp} 扫描最近 {args.hours}h 日志：没有新的可疑候选", flush=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            print("[AI] 扫描失败:", exc, flush=True)
        await asyncio.sleep(args.scan_interval)


# ---------------------------------------------------------------- ui

def cmd_ui(args) -> None:
    _open().close()
    store = RuleStore(config.rules_dir())
    runtime = Runtime()
    ctx = _make_ctx(store, runtime, args.threshold, args.hours)
    httpd = start_ui("127.0.0.1", args.port, ctx)
    print(f"[✓] 控制台已启动：http://127.0.0.1:{args.port}  (Ctrl+C 退出)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        httpd.shutdown()
        print("\n[·] 控制台已停止")


# ---------------------------------------------------------------- query

def cmd_query(args) -> None:
    qtype = QTYPE_CODES.get(args.qtype.upper(), 1)
    pkt = build_query(args.domain, qtype)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    try:
        sock.sendto(pkt, ("127.0.0.1", args.port))
        data, _ = sock.recvfrom(4096)
    except socket.timeout:
        print(f"[✗] 无响应：127.0.0.1:{args.port} 上没有运行 DNS 服务（先执行 serve）")
        sys.exit(1)
    finally:
        sock.close()

    resp = parse_response(data)
    answers = resp["answers"]
    if answers and all(a["data"] in ("0.0.0.0", "::") for a in answers):
        verdict = "已拦截"
    elif resp["rcode"] != 0:
        verdict = f"上游返回错误 rcode={resp['rcode']}"
    elif answers:
        verdict = "已放行"
    else:
        verdict = "已放行（无应答记录）"
    detail = ", ".join(f"{a['type']}={a['data']}" for a in answers) or "-"

    # 本地规则视角：解释为什么被拦/放行；同时看过滤总开关，避免开关关闭时仍显示“命中规则”
    try:
        m = RuleStore(config.rules_dir()).rules.match(args.domain)
        conn = storage.open_db(config.db_path())
        try:
            filtering_on = storage.filter_enabled(conn)
        finally:
            conn.close()
        if not filtering_on:
            would = f"本应命中 {m.rule}（{m.source}）" if m.action == "block" else "本来也未命中规则"
            note = f" | 过滤已关闭，未拦截（{would}）"
        elif m.action in ("block", "allow"):
            note = f" | 规则 {m.rule}（{m.source}）"
        else:
            note = " | 未命中任何规则"
    except Exception:  # noqa: BLE001
        note = ""
    print(f"{args.domain} ({args.qtype.upper()}) → {verdict} | {detail}{note}")


# ---------------------------------------------------------------- log / stats

def cmd_log(args) -> None:
    conn = _open()
    try:
        rows = storage.query_logs(conn, limit=args.limit, action=args.action, q=args.grep)
    finally:
        conn.close()
    if not rows:
        print("（暂无日志）")
        return
    for r in reversed(rows):
        stamp = datetime.fromtimestamp(r["ts"]).strftime("%m-%d %H:%M:%S")
        mark = {"blocked": "拦截", "allowed": "放行", "error": "错误"}.get(r["action"], r["action"])
        rule = f"{r['rule']} ← {r['source']}" if r["rule"] else "-"
        print(f"{stamp}  {mark}  {r['qtype']:<5} {r['domain']:<40} {rule}")


def cmd_stats(args) -> None:
    conn = _open()
    try:
        s = storage.summary(conn)
        cc = storage.candidate_counts(conn)
        filter_on = storage.filter_enabled(conn)
        store = RuleStore(config.rules_dir())
    finally:
        conn.close()

    rate = f"{s['today_block_rate'] * 100:.1f}%"
    print(f"过滤开关 {'开启' if filter_on else '关闭（所有域名直接转发，不拦截）'}")
    print(f"今日查询 {s['today_total']}  今日拦截 {s['today_blocked']}  拦截率 {rate}")
    print(f"累计查询 {s['all_total']}  累计拦截 {s['all_blocked']}")
    print(f"规则总数 {store.rules.total_rules()}（{_fmt_counts(store.rules.counts) or '无'}）")
    print(f"AI 候选：待复核 {cc.get('pending', 0)}，已拦截 {cc.get('blocked', 0)}，已忽略 {cc.get('dismissed', 0)}")
    if s["top_blocked"]:
        print("今日拦截 Top：")
        for item in s["top_blocked"]:
            print(f"  {item['count']:>6}  {item['domain']}")


# ---------------------------------------------------------------- filter 开关

def cmd_filter(args) -> None:
    """广告过滤总开关：on / off / status（写 settings 表，运行中的 DNS 服务实时生效）。"""
    conn = _open()
    try:
        if args.state == "on":
            storage.set_filter_enabled(conn, True)
        elif args.state == "off":
            storage.set_filter_enabled(conn, False)
        enabled = storage.filter_enabled(conn)
    finally:
        conn.close()
    if enabled:
        print("[✓] 广告过滤：开启 —— 命中规则的域名返回 0.0.0.0 / :: 被拦截")
    else:
        print("[✓] 广告过滤：关闭 —— 所有域名直接转发上游，不再拦截（日志来源标记「过滤关闭」，今日拦截数不再增长）")
    print("    控制台右上角有同一个开关；运行中的 DNS 服务下一条查询立即按新状态处理，不用重启。")


def cmd_autoblock(args) -> None:
    """AI 自动拦截开关：高分候选自动写入 user_block.txt。"""
    threshold_arg = getattr(args, "threshold", None)
    if threshold_arg is not None and not (0.0 < threshold_arg <= 1.0):
        print("[✗] 阈值必须在 0 到 1 之间，例如 0.95")
        sys.exit(1)
    conn = _open()
    try:
        if args.state == "on":
            storage.set_auto_block_enabled(conn, True)
        elif args.state == "off":
            storage.set_auto_block_enabled(conn, False)
        if threshold_arg is not None:
            storage.set_auto_block_threshold(conn, threshold_arg)
        enabled = storage.auto_block_enabled(conn)
        threshold = storage.auto_block_threshold(conn, config.DEFAULT_AUTO_BLOCK_THRESHOLD)
    finally:
        conn.close()
    if enabled:
        print(f"[✓] AI 自动拦截：开启 —— 扫描候选分数 ≥ {threshold:.2f} 时自动写入用户拦截规则并立即生效")
        print("    其余分数较低的候选仍会在控制台等待你手动复核。")
    else:
        print(f"[✓] AI 自动拦截：关闭 —— 候选只提示、不自动拦截（当前阈值 {threshold:.2f}，开启后可修改）")
    print("    控制台「AI 可疑候选」面板右上角有同一个开关。")


# ---------------------------------------------------------------- wechat

# 微信广告素材/服务域名（期望被拦截，主要来自 rules/wechat.txt）
_WECHAT_AD_HOSTS = (
    "wxa.wxs.qq.com",
    "wximg.wxs.qq.com",
    "wxsmw.wxs.qq.com",
    "wxsnsdy.wxs.qq.com",
    "wxsnsdythumb.wxs.qq.com",
    "wxsnsad.tc.qq.com",
    "wxsnsdy.tc.qq.com",
    "wxsnsdy.video.qq.com",
    "wxsmsdy.video.qq.com",
    "vweixinthumb.tc.qq.com",
    "ad.weixin.qq.com",
    "ad.wx.com",
)
# 微信内容域名（期望放行，拦了会破坏朋友圈/公众号/视频号正常功能）
_WECHAT_CONTENT_HOSTS = (
    "mp.weixin.qq.com",
    "channels.weixin.qq.com",
    "res.wx.qq.com",
    "mmbiz.qpic.cn",
    "mpvideo.qpic.cn",
    "weixin.qq.com",
)


def cmd_wechat(args) -> None:
    """微信专项自检：广告域名是否都拦住了、内容域名是否都放行了。"""
    rs = RuleStore(config.rules_dir()).rules

    def fmt(host: str) -> str:
        m = rs.match(host)
        if m.action == "block":
            return f"拦截 ← {m.rule}（{m.source}）"
        if m.action == "allow":
            return f"放行 ← {m.rule}（{m.source}）"
        return "放行（未命中规则）"

    print("微信广告域名自检（重点：朋友圈 / 公众号文章）")
    print(f"规则总数 {rs.total_rules()}：{_fmt_counts(rs.counts)}")

    print("\n[广告域名 · 期望拦截]")
    blocked = 0
    for h in _WECHAT_AD_HOSTS:
        hit = rs.match(h).action == "block"
        blocked += 1 if hit else 0
        print(f"  {'✓' if hit else '✗'} {h:<28} {fmt(h)}")
    print(f"  → 已拦截 {blocked}/{len(_WECHAT_AD_HOSTS)}")

    print("\n[内容域名 · 期望放行（被拦会导致朋友圈/公众号/视频号功能异常）]")
    for h in _WECHAT_CONTENT_HOSTS:
        m = rs.match(h)
        print(f"  {'✓' if m.action != 'block' else '✗'} {h:<28} {fmt(h)}")

    print(
        """
说明：
  · 朋友圈广告：腾讯广告服务端插入信息流，DNS 只能让素材/上报域名失效 →
    广告位可能还在，但图片/视频空白、点击与曝光统计失效，无法把广告条目本身删掉。
  · 公众号文中/底部广告：同域接口 https://mp.weixin.qq.com/mp/getappmsgad 下发 JSON，
    DNS 拦不到；要真正去掉需要 HTTPS MITM 响应改写（本原型未实现，片段见 README）。
  · 若发现公众号/小程序图片异常：./adsentry.sh allow <域名> 加白，
    或编辑 data/rules/wechat.txt 把 ||wxs.qq.com^ 换成逐条子域规则。"""
    )


# ---------------------------------------------------------------- train / analyze / candidates

def cmd_train(args) -> None:
    _ensure_home()
    store = RuleStore(config.rules_dir())
    ruleset = store.rules
    known_good = analyzer.load_known_good(config.rules_dir())
    samples = analyzer.build_dataset(ruleset, known_good)
    n_pos = sum(1 for _, y in samples if y == 1)
    n_neg = len(samples) - n_pos
    print(f"[·] 训练集：正样本 {n_pos}（拦截规则域名 + 子域增强），负样本 {n_neg}（常见站点）")
    t0 = time.time()
    model = analyzer.train_model(ruleset, config.rules_dir(), epochs=args.epochs)
    model.save(config.model_path())
    m = model.meta.get("metrics", {})
    print(f"[✓] 训练完成（{time.time() - t0:.1f}s）：词表 {len(model.weights)} 维，验证集 "
          f"准确率 {m.get('accuracy', 0):.1%}，精确率 {m.get('precision', 0):.1%}，召回率 {m.get('recall', 0):.1%}")
    print(f"    模型已保存：{config.model_path()}")


def _print_candidates(cands: List[dict]) -> None:
    if not cands:
        print("（没有达到阈值的可疑候选）")
        return
    print(f"AI 可疑候选 {len(cands)} 个（按可疑度排序）：")
    for c in cands:
        cid = f"#{c['id']:<4}" if c.get("id") is not None else ""
        print(f"  {cid} {c['score']:.2f}  {c['hostname']:<36} {c['hits']:>6} 次")
        print(f"        理由：{'；'.join(c.get('reasons', []))}")
        if c.get("llm"):
            lv = c["llm"]
            print(f"        LLM 复诊：{lv.get('verdict')} —— {lv.get('note')}")


def cmd_analyze(args) -> None:
    conn = _open()
    try:
        store = RuleStore(config.rules_dir())
        ruleset = store.rules
        model = analyzer.ensure_model(ruleset, config.rules_dir(), config.model_path())
        cands = analyzer.analyze_requests(
            conn,
            ruleset,
            model,
            analyzer.load_known_good(config.rules_dir()),
            hours=args.hours,
            threshold=args.threshold,
            top=args.top,
        )
    finally:
        conn.close()

    if args.llm and cands:
        try:
            verdicts = llm.review(cands)
            for c in cands:
                if c["hostname"] in verdicts:
                    c["llm"] = verdicts[c["hostname"]]
        except Exception as exc:  # noqa: BLE001
            print(f"[!] LLM 复诊跳过：{exc}")

    if args.json:
        print(json.dumps(cands, ensure_ascii=False, indent=2))
    else:
        print(f"扫描窗口：最近 {args.hours} 小时 · 阈值 {args.threshold} · 数据：{config.db_path()}")
        _print_candidates(cands)

    if args.apply and cands:
        for c in cands:
            append_user_rule(config.rules_dir(), c["hostname"], allow=False)
        conn = _open()
        try:
            for c in cands:
                if c.get("id") is not None:
                    storage.set_candidate_status(conn, c["id"], "blocked")
        finally:
            conn.close()
        print(f"[✓] 已将 {len(cands)} 个候选写入用户拦截规则（user_block.txt），下次查询立即生效")


def cmd_candidates(args) -> None:
    conn = _open()
    try:
        status = None if args.status == "all" else args.status
        rows = storage.list_candidates(conn, status=status, limit=args.limit)
    finally:
        conn.close()
    if not rows:
        print("（暂无候选）")
        return
    label = {"pending": "待复核", "blocked": "已拦截", "dismissed": "已忽略"}
    print(f"AI 候选（{label.get(args.status, '全部')}）共 {len(rows)} 条：")
    for c in rows:
        print(f"  #{c['id']:<4} {c['score']:.2f}  {c['hostname']:<36} {c['hits']:>6} 次  [{label.get(c['status'], c['status'])}]")
        print(f"        理由：{'；'.join(c['reasons'])}")
    print("\n提示：拦截用 `adsentry block <域名>`，忽略用 `adsentry allow <域名>`；也可以在控制台里一键处理。")


# ---------------------------------------------------------------- block / allow / import

def _add_rule_cmd(domain: str, allow: bool) -> None:
    _ensure_home()
    raw = domain
    domain = domain_from_url_input(domain)
    if not domain:
        print(f"[✗] 无法识别的网址或域名：{raw}（示例：https://ad.example.com/banner 或 ad.example.com）")
        sys.exit(1)
    path = append_user_rule(config.rules_dir(), domain, allow=allow)
    rs = load_rules_from_dir(config.rules_dir())
    m = rs.match(domain)
    print(f"[✓] 已写入用户{'放行' if allow else '拦截'}规则：{path}")
    print(f"    当前匹配 {domain} → {m.action}（规则 {m.rule or '-'}，来源 {m.source or '-'}）")
    if not allow:
        conn = _open()
        try:
            conn.execute(
                "UPDATE candidates SET status='blocked', updated_at=? WHERE hostname=? AND status='pending'",
                (time.time(), domain),
            )
            conn.commit()
        finally:
            conn.close()
    print("    若 serve 正在运行，用控制台操作会即时热加载；CLI 写入的规则在下次扫描或重启后生效。")


def cmd_block(args) -> None:
    _add_rule_cmd(args.domain, allow=False)


def cmd_allow(args) -> None:
    _add_rule_cmd(args.domain, allow=True)


def cmd_import(args) -> None:
    _ensure_home()
    src = Path(args.path).expanduser()
    if not src.exists():
        print(f"[✗] 文件不存在：{src}")
        sys.exit(1)
    name = args.name or src.stem
    dest_dir = config.rules_dir() / "imported"
    dest = dest_dir / f"{name}.txt"
    shutil.copyfile(src, dest)
    rs = load_rules_from_dir(config.rules_dir())
    print(f"[✓] 已导入 {dest}")
    print(f"    规则总数 {rs.total_rules()}：{_fmt_counts(rs.counts)}（无法识别或跳过 {rs.skipped} 行）")


# ---------------------------------------------------------------- 入口

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adsentry",
        description=f"AdSentry v{__version__} —— macOS 本地 DNS 广告过滤 + AI 漏网请求分析（最小原型）",
    )
    parser.add_argument("--version", action="version", version=f"AdSentry {__version__}")
    sub = parser.add_subparsers(dest="cmd", metavar="<command>")

    p = sub.add_parser("serve", help="启动 DNS 过滤服务 + 本地控制台 + 定时 AI 扫描")
    p.add_argument("--host", default=config.DEFAULT_DNS_HOST)
    p.add_argument("--port", type=int, default=config.DEFAULT_DNS_PORT,
                   help="DNS 端口，默认 5300；接管系统 DNS 时用 53（需 sudo）")
    p.add_argument("--upstream", action="append", metavar="IP",
                   help="上游 DNS，可多次指定；默认 223.5.5.5, 119.29.29.29, 8.8.8.8")
    p.add_argument("--ui", type=int, default=config.DEFAULT_UI_PORT, help="控制台端口，0 表示不启动")
    p.add_argument("--scan-interval", type=int, default=600, help="AI 扫描间隔（秒），0 表示不自动扫描")
    p.add_argument("--threshold", type=float, default=config.DEFAULT_THRESHOLD, help="AI 候选判定阈值")
    p.add_argument("--hours", type=int, default=config.DEFAULT_SCAN_HOURS, help="每次扫描回看多少小时的日志")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("ui", help="只启动本地控制台")
    p.add_argument("--port", type=int, default=config.DEFAULT_UI_PORT)
    p.add_argument("--threshold", type=float, default=config.DEFAULT_THRESHOLD)
    p.add_argument("--hours", type=int, default=config.DEFAULT_SCAN_HOURS)
    p.set_defaults(func=cmd_ui)

    p = sub.add_parser("query", help="向本地 DNS 服务发一条查询，验证拦截效果")
    p.add_argument("domain")
    p.add_argument("--qtype", default="A", help="A / AAAA / HTTPS ...，默认 A")
    p.add_argument("--port", type=int, default=config.DEFAULT_DNS_PORT)
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("log", help="查看最近请求日志")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.add_argument("--action", choices=["blocked", "allowed", "error"])
    p.add_argument("--grep", metavar="KEYWORD", help="按域名关键字过滤")
    p.set_defaults(func=cmd_log)

    p = sub.add_parser("stats", help="查看汇总统计")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("filter", help="广告过滤总开关：开启 / 关闭 / 查看状态")
    p.add_argument("state", nargs="?", default="status", choices=["on", "off", "status"],
                   help="on 开启过滤 / off 关闭过滤 / status 查看（默认）")
    p.set_defaults(func=cmd_filter)

    p = sub.add_parser("autoblock", help="AI 自动拦截开关：高分候选自动加入拦截规则")
    p.add_argument("state", nargs="?", default="status", choices=["on", "off", "status"],
                   help="on 开启自动拦截 / off 关闭 / status 查看（默认）")
    p.add_argument("--threshold", type=float, default=None,
                   help=f"自动拦截阈值 0~1（默认 {config.DEFAULT_AUTO_BLOCK_THRESHOLD}）")
    p.set_defaults(func=cmd_autoblock)

    p = sub.add_parser("wechat", help="微信朋友圈 / 公众号广告防护自检（看广告域名是否拦住、内容域名是否放行）")
    p.set_defaults(func=cmd_wechat)

    p = sub.add_parser("train", help="用规则库重新训练 AI 域名评分模型")
    p.add_argument("--epochs", type=int, default=15)
    p.set_defaults(func=cmd_train)

    p = sub.add_parser("analyze", help="扫描日志，找出漏拦的可疑广告/追踪域名")
    p.add_argument("--hours", type=int, default=config.DEFAULT_SCAN_HOURS)
    p.add_argument("--threshold", type=float, default=config.DEFAULT_THRESHOLD)
    p.add_argument("--top", type=int, default=25)
    p.add_argument("--llm", action="store_true", help="用 OpenAI 兼容接口的 LLM 做二次复诊（需配置环境变量）")
    p.add_argument("--apply", action="store_true", help="把命中的候选直接写成用户拦截规则（谨慎）")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("candidates", help="查看 AI 候选列表")
    p.add_argument("--status", default="pending", choices=["pending", "blocked", "dismissed", "all"])
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(func=cmd_candidates)

    p = sub.add_parser("block", help="加入用户拦截规则（网址或域名）")
    p.add_argument("domain")
    p.set_defaults(func=cmd_block)

    p = sub.add_parser("allow", help="加入用户放行规则（网址或域名）")
    p.add_argument("domain")
    p.set_defaults(func=cmd_allow)

    p = sub.add_parser("import", help="导入 hosts / AdBlock 格式的规则列表文件")
    p.add_argument("path")
    p.add_argument("--name", help="在 imported/ 下的文件名（默认取源文件名）")
    p.set_defaults(func=cmd_import)

    return parser


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()