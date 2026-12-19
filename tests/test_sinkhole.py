import contextlib
import io
import os
import socket
import struct
import tempfile
import threading
import unittest

from sinkhole.blocklist import build, compress, is_blocked, normalize, parse, parse_line, render
from sinkhole.cli import main
from sinkhole.dns import (RCODE_NXDOMAIN, RCODE_SERVFAIL, TYPE_AAAA, TYPE_HTTPS, DnsError, blocked_reply,
                          build_query, parse_answer_ips, parse_query, read_name)
from sinkhole.server import Sinkhole, serve

MIXED = """\
# hosts style
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.net  # inline comment
0.0.0.0 localhost
! adblock style
||doubleclick.example^
||cdn.example.org^$third-party
@@||good.example^
address=/malware.example/0.0.0.0
local-zone: "phish.example" always_nxdomain
plain.example
*.wild.example
not a domain
192.168.1.1
"""


class Blocklist(unittest.TestCase):
    def test_parse_every_format(self):
        self.assertEqual(parse(MIXED), {"ads.example.com", "tracker.example.net", "doubleclick.example",
                                        "malware.example", "phish.example", "plain.example", "wild.example"})

    def test_normalize(self):
        self.assertEqual(normalize("Ads.Example.COM."), "ads.example.com")
        for bad in ("localhost", "com", "-bad.example", "1.2.3.4", "a..b", "x" * 64 + ".com"):
            self.assertIsNone(normalize(bad), bad)
        self.assertIsNone(parse_line("@@||ok.example^"))

    def test_subdomains_and_allowlist(self):
        blocked = {"example.com"}
        self.assertTrue(is_blocked("a.b.example.com", blocked))
        self.assertFalse(is_blocked("notexample.com", blocked))
        self.assertFalse(is_blocked("login.example.com", blocked, {"login.example.com"}))
        # the most specific entry wins: a blocked child stays blocked under an allowed parent
        self.assertTrue(is_blocked("ads.login.example.com", {"ads.login.example.com"}, {"example.com"}))

    def test_compress_and_build(self):
        self.assertEqual(compress({"example.com", "ads.example.com", "x.y.example.com", "other.org"}),
                         {"example.com", "other.org"})
        self.assertEqual(build(["a.example\nb.example\n"], allow=["b.example"]), {"a.example"})

    def test_render_formats(self):
        d = {"b.example", "a.example"}
        self.assertEqual(render(d, "hosts"), "0.0.0.0 a.example\n0.0.0.0 b.example\n")
        self.assertEqual(render(d, "adblock", "hi").splitlines()[0], "! hi")
        self.assertIn('local-zone: "a.example" always_nxdomain', render(d, "unbound"))
        for fmt in ("hosts", "adblock", "dnsmasq", "unbound", "plain"):
            self.assertEqual(parse(render(d, fmt, "header line")), d, fmt)


class Wire(unittest.TestCase):
    def test_query_roundtrip(self):
        q = parse_query(build_query(0x1234, "Ads.Example.com", TYPE_AAAA))
        self.assertEqual((q.id, q.name, q.qtype), (0x1234, "ads.example.com", TYPE_AAAA))

    def test_blocked_replies(self):
        q = parse_query(build_query(7, "ads.example.com"))
        self.assertEqual(parse_answer_ips(blocked_reply(q)), (0, ["0.0.0.0"]))
        q6 = parse_query(build_query(7, "ads.example.com", TYPE_AAAA))
        self.assertEqual(parse_answer_ips(blocked_reply(q6)), (0, ["::"]))
        self.assertEqual(parse_answer_ips(blocked_reply(q, "nxdomain")), (RCODE_NXDOMAIN, []))
        qh = parse_query(build_query(7, "ads.example.com", TYPE_HTTPS))
        self.assertEqual(parse_answer_ips(blocked_reply(qh)), (0, []))

    def test_bad_input(self):
        for bad in (b"", b"\0" * 5, build_query(1, "a.b")[:-3], b"\x00\x01\x81\x80" + b"\0" * 8):
            with self.assertRaises(DnsError):
                parse_query(bad)
        loop = b"\0" * 12 + b"\xc0\x0c"
        with self.assertRaises(DnsError):
            read_name(loop, 12)


class FakeUpstream:
    """Answers every query with 93.184.216.34."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self.seen = []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                msg, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            q = parse_query(msg)
            self.seen.append(q.name)
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
            self.sock.sendto(struct.pack("!HHHHHH", q.id, 0x8180, 1, 1, 0, 0) + q.question + ans, peer)


class Server(unittest.TestCase):
    def setUp(self):
        self.up = FakeUpstream()
        self.sink = Sinkhole({"ads.example"}, {"ok.ads.example"}, self.up.addr, log=lambda *_: None)
        self.srv = serve(self.sink, "127.0.0.1", 0)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.up.sock.close()

    def ask(self, name):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(build_query(99, name), ("127.0.0.1", self.port))
            return parse_answer_ips(s.recvfrom(4096)[0])

    def test_blocks_and_forwards(self):
        self.assertEqual(self.ask("x.ads.example"), (0, ["0.0.0.0"]))
        self.assertEqual(self.ask("ok.ads.example"), (0, ["93.184.216.34"]))
        self.assertEqual(self.ask("github.com"), (0, ["93.184.216.34"]))
        self.assertEqual(self.up.seen, ["ok.ads.example", "github.com"], "blocked names never leave")
        self.assertEqual((self.sink.stats.queries, self.sink.stats.blocked), (3, 1))

    def test_dead_upstream_gives_servfail(self):
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(("127.0.0.1", 0))
        sink = Sinkhole(set(), upstream=dead.getsockname(), timeout=0.2, log=lambda *_: None)
        rcode, _ = parse_answer_ips(sink.handle(build_query(5, "github.com")))
        dead.close()
        self.assertEqual(rcode, RCODE_SERVFAIL)


class Cli(unittest.TestCase):
    def test_build_and_check(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "in.txt")
            with open(src, "w") as f:
                f.write(MIXED)
            out = os.path.join(d, "out.txt")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["build", "-i", src, "-f", "adblock", "-o", out]), 0)
            with open(out) as f:
                self.assertIn("||malware.example^", f.read())
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(main(["check", "a.ads.example.com", "github.com", "-l", out]), 1)
            self.assertIn("BLOCKED  a.ads.example.com", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
