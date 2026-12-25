"""本地 DNS 代理（UDP）。

流程：收到查询 → 解析问题区 → 检查过滤总开关（settings 表，控制台/CLI 可实时切换）
  - 过滤开启 且 命中拦截规则：直接返回 0.0.0.0（A）/ ::（AAAA），不访问上游
  - 其余（含显式放行、过滤关闭）：转发到上游 DNS，把原始应答回给客户端
  - 所有上游都超时：返回 SERVFAIL
每次查询都会异步写入 query_log（包含放行的请求，供 AI 分析“漏网”域名）；
过滤关闭期间的放行记录 source 标记为「过滤关闭」，方便统计页区分。
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct
import time
from typing import Dict, List, Optional, Tuple

from . import storage
from .rules import RuleStore

QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}
QTYPE_CODES = {v: k for k, v in QTYPE_NAMES.items()}


def qtype_name(qtype: int) -> str:
    return QTYPE_NAMES.get(qtype, str(qtype))


# ---------------------------------------------------------------- 报文处理

def parse_question(data: bytes) -> Tuple[str, int, int, int]:
    """解析 DNS 问题区，返回 (qname, qtype, qclass, 问题区结束偏移)。"""
    if len(data) < 12:
        raise ValueError("packet too short")
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount < 1:
        raise ValueError("no question")
    off = 12
    labels: List[str] = []
    while True:
        if off >= len(data):
            raise ValueError("truncated qname")
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0:
            raise ValueError("compressed qname in question")
        off += 1
        if off + ln > len(data):
            raise ValueError("truncated label")
        labels.append(data[off:off + ln].decode("ascii", errors="replace"))
        off += ln
    if off + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack("!HH", data[off:off + 4])
    return ".".join(labels).lower(), qtype, qclass, off + 4


def build_response(query: bytes, qend: int, qtype: int, rcode: int = 0,
                   answer_ip: Optional[str] = None) -> bytes:
    """构造应答。answer_ip 非空且 qtype 为 A/AAAA 时附带一条应答记录（用于拦截）。"""
    tid = query[:2]
    rd = query[2] & 0x01
    flags = 0x8000 | (rd << 8) | 0x0080 | (rcode & 0x0F)
    question = query[12:qend]
    answer = b""
    ancount = 0
    if rcode == 0 and answer_ip is not None and qtype in (1, 28):
        if qtype == 1:
            rdata = socket.inet_aton(answer_ip)
        else:
            rdata = socket.inet_pton(socket.AF_INET6, answer_ip)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata
        ancount = 1
    header = tid + struct.pack("!HHHHH", flags, 1, ancount, 0, 0)
    return header + question + answer


def build_query(name: str, qtype: int = 1, tid: Optional[int] = None) -> bytes:
    tid = random.randint(0, 0xFFFF) if tid is None else tid
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD=1
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _skip_name(data: bytes, off: int) -> int:
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        ln = data[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:
            return off + 2
        off += 1 + ln


def _read_name(data: bytes, off: int) -> Tuple[str, int]:
    """解析（可能带压缩指针的）域名，返回 (name, 下一个偏移)。"""
    parts: List[str] = []
    end_off = off
    jumped = False
    hops = 0
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        ln = data[off]
        if ln == 0:
            if not jumped:
                end_off = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = struct.unpack("!H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end_off = off + 2
            jumped = True
            hops += 1
            if hops > 20:
                raise ValueError("pointer loop")
            off = ptr
            continue
        parts.append(data[off + 1:off + 1 + ln].decode("ascii", errors="replace"))
        off += 1 + ln
        if not jumped:
            end_off = off
    return ".".join(parts), end_off


def parse_response(data: bytes) -> Dict:
    """解析响应报文，返回 {id, rcode, answers: [{type, ttl, data}]}，用于 CLI 展示与测试。"""
    tid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):
        off = _skip_name(data, off) + 4
    answers = []
    for _ in range(an):
        _name, off = _read_name(data, off)
        atype, _aclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rd_start = off
        rdata = data[off:off + rdlen]
        off += rdlen
        if atype == 1 and rdlen == 4:
            value = socket.inet_ntoa(rdata)
        elif atype == 28 and rdlen == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif atype == 5:
            try:
                value, _ = _read_name(data, rd_start)
            except ValueError:
                value = rdata.hex()
        else:
            value = rdata.hex()
        answers.append({"type": qtype_name(atype), "ttl": ttl, "data": value})
    return {"id": tid, "rcode": rcode, "answers": answers}


# ---------------------------------------------------------------- 服务本体

class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, server: "DNSProxy") -> None:
        self.server = server

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.server._spawn(self.server._handle(data, addr, self.transport))


class DNSProxy:
    def __init__(
        self,
        host: str,
        port: int,
        rule_store: RuleStore,
        upstreams,
        db_path,
        upstream_timeout: float = 2.5,
    ) -> None:
        self.host = host
        self.port = port
        self.bound_port = port
        self.rule_store = rule_store
        self.upstreams = tuple(upstreams)
        self.db_path = str(db_path)
        self.upstream_timeout = upstream_timeout
        self._transport = None
        self._tasks = set()
        self._queue: Optional[asyncio.Queue] = None
        self._writer_task = None
        self._conn = None
        self.counter = {"queries": 0, "blocked": 0, "errors": 0}

    # -- 生命周期
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._conn = storage.open_db(self.db_path)
        storage.init_db(self._conn)
        self._queue = asyncio.Queue(maxsize=10000)
        self._writer_task = loop.create_task(self._writer_loop())
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _Protocol(self), local_addr=(self.host, self.port)
        )
        self._transport = transport
        try:
            self.bound_port = transport.get_extra_info("sockname")[1]
        except (OSError, IndexError, TypeError):
            self.bound_port = self.port

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        for task in list(self._tasks):
            task.cancel()
        if self._writer_task is not None:
            self._writer_task.cancel()
            try:
                await self._writer_task
            except BaseException:  # noqa: BLE001 - 取消时忽略
                pass
            self._writer_task = None
        if self._conn is not None:
            try:
                self._conn.commit()
                self._conn.close()
            finally:
                self._conn = None

    # -- 内部
    def _spawn(self, coro) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _writer_loop(self) -> None:
        while True:
            item = await self._queue.get()
            batch = [item]
            await asyncio.sleep(0.1)  # 攒一小批再写，降低 SQLite 提交次数
            while not self._queue.empty():
                batch.append(self._queue.get_nowait())
            try:
                storage.insert_logs(self._conn, batch)
            except Exception as exc:  # noqa: BLE001 - 日志失败不能影响 DNS
                print("[dns] 写日志失败:", exc)

    def _log(self, ts: float, qname: str, qtype: int, addr, action: str,
             rule: str, source: str, latency_ms: float) -> None:
        if self._queue is None:
            return
        row = {
            "ts": ts,
            "domain": qname,
            "qtype": qtype_name(qtype),
            "client": addr[0] if addr else "",
            "action": action,
            "rule": rule or "",
            "source": source or "",
            "latency_ms": round(latency_ms, 2),
        }
        try:
            self._queue.put_nowait(row)
        except asyncio.QueueFull:
            pass

    def _filtering_enabled(self) -> bool:
        """过滤总开关（每次查询都读 settings 表，控制台/CLI 切换后下一条查询立即生效）。"""
        if self._conn is None:
            return True
        try:
            return storage.filter_enabled(self._conn)
        except Exception:  # noqa: BLE001 - 开关读取失败时保持默认：继续过滤
            return True

    async def _handle(self, data: bytes, addr, transport) -> None:
        t0 = time.monotonic()
        try:
            qname, qtype, _qclass, qend = parse_question(data)
        except ValueError:
            return
        ts = time.time()
        self.counter["queries"] += 1
        if self._filtering_enabled():
            m = self.rule_store.rules.match(qname)
            matched_rule = m.rule or ""
            matched_source = m.source or ""
        else:
            # 总开关关闭：不匹配规则，全部放行转发
            m = None
            matched_rule = ""
            matched_source = "过滤关闭"

        if m is not None and m.action == "block":
            self.counter["blocked"] += 1
            answer_ip = "0.0.0.0" if qtype == 1 else "::"
            transport.sendto(build_response(data, qend, qtype, 0, answer_ip), addr)
            self._log(ts, qname, qtype, addr, "blocked", matched_rule, matched_source,
                      (time.monotonic() - t0) * 1000)
            return

        ok = await self._forward(data, addr, transport, qend, qtype)
        if ok:
            self._log(ts, qname, qtype, addr, "allowed", matched_rule, matched_source,
                      (time.monotonic() - t0) * 1000)
        else:
            self.counter["errors"] += 1
            self._log(ts, qname, qtype, addr, "error", matched_rule, matched_source,
                      (time.monotonic() - t0) * 1000)

    async def _forward(self, data: bytes, addr, transport, qend: int, qtype: int) -> bool:
        loop = asyncio.get_running_loop()
        for upstream in self.upstreams:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                sock.connect((upstream, 53))
                await loop.sock_sendall(sock, data)
                resp = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=self.upstream_timeout)
                transport.sendto(resp, addr)
                return True
            except (asyncio.TimeoutError, OSError):
                continue
            finally:
                sock.close()
        try:
            transport.sendto(build_response(data, qend, qtype, rcode=2), addr)  # SERVFAIL
        except OSError:
            pass
        return False