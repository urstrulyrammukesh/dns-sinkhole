"""Just enough of the DNS wire format (RFC 1035) to read a question and write a blocked answer."""
from __future__ import annotations

import struct
from dataclasses import dataclass

TYPE_A, TYPE_AAAA, TYPE_HTTPS = 1, 28, 65
TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
              33: "SRV", 65: "HTTPS", 255: "ANY"}
RCODE_NOERROR, RCODE_FORMERR, RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_REFUSED = 0, 1, 2, 3, 5


@dataclass
class Query:
    id: int
    flags: int
    name: str
    qtype: int
    qclass: int
    question: bytes   # the raw question section, copied into the reply


class DnsError(ValueError):
    pass


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Read a (possibly compressed) name; returns the name and the offset just after it."""
    labels, jumps, end = [], 0, None
    while True:
        if off >= len(msg):
            raise DnsError("name runs past the end")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DnsError("bad pointer")
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            jumps += 1
            if jumps > 20:
                raise DnsError("pointer loop")
            continue
        if n == 0:
            return ".".join(labels), (end if end is not None else off + 1)
        if n > 63 or off + 1 + n > len(msg):
            raise DnsError("bad label")
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace").lower())
        off += 1 + n


def parse_query(msg: bytes) -> Query:
    if len(msg) < 12:
        raise DnsError("too short")
    qid, flags, qd = struct.unpack("!HHH", msg[:6])
    if flags & 0x8000:
        raise DnsError("this is a response, not a query")
    if qd != 1:
        raise DnsError("only one question per query is supported")
    name, off = read_name(msg, 12)
    if off + 4 > len(msg):
        raise DnsError("question cut off")
    qtype, qclass = struct.unpack("!HH", msg[off:off + 4])
    return Query(qid, flags, name, qtype, qclass, msg[12:off + 4])


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            b = label.encode("ascii")
            out += bytes([len(b)]) + b
    return out + b"\0"


def build_query(qid: int, name: str, qtype: int = TYPE_A) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, 1)


def blocked_reply(q: Query, mode: str = "null", ttl: int = 300) -> bytes:
    """mode 'null' answers A with 0.0.0.0 and AAAA with ::; mode 'nxdomain' says the name does not exist."""
    rd = q.flags & 0x0100
    if mode == "nxdomain":
        flags = 0x8000 | 0x0080 | rd | RCODE_NXDOMAIN
        return struct.pack("!HHHHHH", q.id, flags, 1, 0, 0, 0) + q.question
    flags = 0x8000 | 0x0080 | rd | RCODE_NOERROR
    if q.qtype == TYPE_A:
        rdata = bytes(4)
    elif q.qtype == TYPE_AAAA:
        rdata = bytes(16)
    else:  # other types (HTTPS, MX, TXT...) get an empty answer so clients fall back to A/AAAA
        return struct.pack("!HHHHHH", q.id, flags, 1, 0, 0, 0) + q.question
    answer = b"\xc0\x0c" + struct.pack("!HHIH", q.qtype, 1, ttl, len(rdata)) + rdata
    return struct.pack("!HHHHHH", q.id, flags, 1, 1, 0, 0) + q.question + answer


def error_reply(msg: bytes, rcode: int) -> bytes:
    """Best-effort error reply that echoes the id (and question, if it can be read)."""
    if len(msg) < 2:
        return b""
    qid = struct.unpack("!H", msg[:2])[0]
    try:
        q = parse_query(msg)
        return struct.pack("!HHHHHH", qid, 0x8080 | (q.flags & 0x0100) | rcode, 1, 0, 0, 0) + q.question
    except DnsError:
        return struct.pack("!HHHHHH", qid, 0x8080 | rcode, 0, 0, 0, 0)


def parse_answer_ips(msg: bytes) -> tuple[int, list[str]]:
    """rcode and the A/AAAA addresses in a reply (used by `check` and the tests)."""
    import ipaddress

    _, flags, qd, an = struct.unpack("!HHHH", msg[:8])
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4
    ips = []
    for _ in range(an):
        _, off = read_name(msg, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        data = msg[off:off + rdlen]
        if rtype == TYPE_A and rdlen == 4:
            ips.append(str(ipaddress.IPv4Address(data)))
        elif rtype == TYPE_AAAA and rdlen == 16:
            ips.append(str(ipaddress.IPv6Address(data)))
        off += rdlen
    return flags & 0x000F, ips
