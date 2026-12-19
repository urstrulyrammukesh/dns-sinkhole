"""A UDP DNS server that answers blocked names itself and forwards the rest upstream."""
from __future__ import annotations

import collections
import signal
import socket
import socketserver
import threading
import time
from dataclasses import dataclass, field

from .blocklist import is_blocked
from .dns import (RCODE_FORMERR, RCODE_SERVFAIL, TYPE_NAMES, DnsError, blocked_reply, error_reply,
                  parse_query)


@dataclass
class Stats:
    queries: int = 0
    blocked: int = 0
    forwarded: int = 0
    failed: int = 0
    top_blocked: collections.Counter = field(default_factory=collections.Counter)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def summary(self) -> str:
        pct = 100 * self.blocked / self.queries if self.queries else 0
        lines = [f"{self.queries} queries, {self.blocked} blocked ({pct:.0f}%), "
                 f"{self.forwarded} forwarded, {self.failed} upstream failures"]
        for name, n in self.top_blocked.most_common(10):
            lines.append(f"  {n:>5}  {name}")
        return "\n".join(lines)


class Sinkhole:
    def __init__(self, blocked: set[str], allowed: set[str] = frozenset(),
                 upstream: tuple[str, int] = ("1.1.1.1", 53), mode: str = "null",
                 timeout: float = 3.0, log=print):
        self.blocked, self.allowed = blocked, allowed
        self.upstream, self.mode, self.timeout, self.log = upstream, mode, timeout, log
        self.stats = Stats()

    def forward(self, msg: bytes) -> bytes:
        family = socket.AF_INET6 if ":" in self.upstream[0] else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(msg, self.upstream)
            while True:
                data, _ = s.recvfrom(4096)
                if data[:2] == msg[:2]:      # ignore stray replies with another id
                    return data

    def handle(self, msg: bytes, client: str = "-") -> bytes:
        try:
            q = parse_query(msg)
        except DnsError:
            return error_reply(msg, RCODE_FORMERR)
        qt = TYPE_NAMES.get(q.qtype, str(q.qtype))
        with self.stats.lock:
            self.stats.queries += 1
        if is_blocked(q.name, self.blocked, self.allowed):
            with self.stats.lock:
                self.stats.blocked += 1
                self.stats.top_blocked[q.name] += 1
            self.log(f"BLOCK    {client:<15} {qt:<5} {q.name}")
            return blocked_reply(q, self.mode)
        try:
            reply = self.forward(msg)
        except OSError:
            with self.stats.lock:
                self.stats.failed += 1
            self.log(f"SERVFAIL {client:<15} {qt:<5} {q.name}")
            return error_reply(msg, RCODE_SERVFAIL)
        with self.stats.lock:
            self.stats.forwarded += 1
        self.log(f"ok       {client:<15} {qt:<5} {q.name}")
        return reply


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        reply = self.server.sinkhole.handle(data, self.client_address[0])
        if reply:
            sock.sendto(reply, self.client_address)


class _UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(sinkhole: Sinkhole, host: str = "127.0.0.1", port: int = 5353) -> _UDPServer:
    srv = _UDPServer((host, port), _Handler)
    srv.sinkhole = sinkhole
    return srv


def run_forever(sinkhole: Sinkhole, host: str, port: int) -> None:
    srv = serve(sinkhole, host, port)
    sinkhole.log(f"dns-sinkhole listening on {host}:{srv.server_address[1]} "
                 f"({len(sinkhole.blocked)} blocked domains, upstream {sinkhole.upstream[0]})")
    started = time.time()

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)   # `kill` and service managers stop it cleanly too
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        sinkhole.log(f"\nstopped after {time.time() - started:.0f} s\n{sinkhole.stats.summary()}")
