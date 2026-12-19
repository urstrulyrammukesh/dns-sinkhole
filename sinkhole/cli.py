"""dns-sinkhole: merge blocklists and run a small blocking DNS server."""
from __future__ import annotations

import argparse
import datetime
import os
import random
import socket
import ssl
import sys
import urllib.request

from . import __version__
from .blocklist import FORMATS, build, is_blocked, normalize, parse, render
from .dns import RCODE_NXDOMAIN, build_query, parse_answer_ips
from .server import Sinkhole, run_forever


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):
        for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(bundle):
                ctx.load_verify_locations(bundle)
                break
    return ctx


def read_source(src: str) -> str:
    """A local path or an http(s) URL."""
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": f"dns-sinkhole/{__version__}"})
        with urllib.request.urlopen(req, timeout=60, context=_ssl_context()) as r:
            return r.read().decode("utf-8", "replace")
    with open(src, encoding="utf-8", errors="replace") as f:
        return f.read()


def load(sources: list[str]) -> list[str]:
    texts = []
    for s in sources:
        try:
            texts.append(read_source(s))
        except OSError as e:
            sys.exit(f"dns-sinkhole: cannot read {s}: {e}")
    return texts


def cmd_build(a) -> int:
    texts = load(a.input)
    allow = [ln for t in load(a.allow) for ln in t.splitlines()] if a.allow else []
    raw = sum(len(parse(t)) for t in texts)
    domains = build(texts, allow, compress_tree=not a.no_compress)
    header = (f"built by dns-sinkhole {__version__} on {datetime.date.today()}\n"
              f"sources: {', '.join(a.input)}\n{len(domains)} domains")
    out = render(domains, a.format, header)
    if a.output == "-":
        sys.stdout.write(out)
    else:
        with open(a.output, "w") as f:
            f.write(out)
    print(f"{raw} entries in, {len(domains)} domains out ({a.format})", file=sys.stderr)
    return 0


def cmd_check(a) -> int:
    blocked = build(load(a.list), compress_tree=False)
    allowed = {d for t in load(a.allow) for d in parse(t)} if a.allow else set()
    worst = 0
    for name in a.domain:
        hit = is_blocked(name, blocked, allowed)
        print(f"{'BLOCKED' if hit else 'allowed'}  {normalize(name) or name}")
        worst |= hit
    return int(worst)


def cmd_serve(a) -> int:
    blocked = build(load(a.list), compress_tree=False)
    allowed = {d for t in load(a.allow) for d in parse(t)} if a.allow else set()
    host, _, port = a.upstream.rpartition(":") if a.upstream.count(":") == 1 else (a.upstream, "", "53")
    sink = Sinkhole(blocked, allowed, (host, int(port or 53)), a.mode,
                    log=(lambda m: print(m, flush=True)) if not a.quiet else (lambda *_: None))
    run_forever(sink, a.host, a.port)
    return 0


def cmd_query(a) -> int:
    """Tiny dig: ask a DNS server (e.g. the running sinkhole) for an A record."""
    qtype = 28 if a.aaaa else 1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(build_query(random.randrange(65536), a.name, qtype), (a.server, a.port))
        reply, _ = s.recvfrom(4096)
    rcode, ips = parse_answer_ips(reply)
    print("NXDOMAIN" if rcode == RCODE_NXDOMAIN else (" ".join(ips) or f"no answer (rcode {rcode})"))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dns-sinkhole", description=__doc__)
    ap.add_argument("--version", action="version", version=f"dns-sinkhole {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="merge and clean blocklists into one file")
    b.add_argument("-i", "--input", nargs="+", required=True, help="files or URLs, any common format")
    b.add_argument("-a", "--allow", nargs="*", default=[], help="allowlist files (never block these)")
    b.add_argument("-f", "--format", choices=sorted(FORMATS), default="hosts")
    b.add_argument("-o", "--output", default="-")
    b.add_argument("--no-compress", action="store_true", help="keep subdomains of blocked domains")
    b.set_defaults(func=cmd_build)

    c = sub.add_parser("check", help="is this domain blocked by these lists?")
    c.add_argument("domain", nargs="+")
    c.add_argument("-l", "--list", nargs="+", required=True)
    c.add_argument("-a", "--allow", nargs="*", default=[])
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("serve", help="run the blocking DNS server")
    s.add_argument("-l", "--list", nargs="+", required=True)
    s.add_argument("-a", "--allow", nargs="*", default=[])
    s.add_argument("--host", default="127.0.0.1", help="address to listen on (0.0.0.0 for your whole LAN)")
    s.add_argument("--port", type=int, default=5353, help="53 needs root; default 5353")
    s.add_argument("--upstream", default="1.1.1.1:53", help="where allowed queries go")
    s.add_argument("--mode", choices=["null", "nxdomain"], default="null",
                   help="answer blocked names with 0.0.0.0/:: or with NXDOMAIN")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_serve)

    q = sub.add_parser("query", help="ask a DNS server for a name (a tiny dig)")
    q.add_argument("name")
    q.add_argument("--server", default="127.0.0.1")
    q.add_argument("--port", type=int, default=5353)
    q.add_argument("--aaaa", action="store_true")
    q.set_defaults(func=cmd_query)

    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
