"""Read blocklists in any common format, clean them, and write them back out."""
from __future__ import annotations

import re
from typing import Iterable

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_SINK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "localhost"}
_NOT_DOMAINS = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
                "ip6-loopback", "0.0.0.0"}


def normalize(domain: str) -> str | None:
    """Lower-case, strip a trailing dot and wildcards; None if it is not a real domain name."""
    d = domain.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if d in _NOT_DOMAINS or "." not in d or len(d) > 253:
        return None
    labels = d.split(".")
    if not all(_LABEL.match(lab) for lab in labels):
        return None
    if labels[-1].isdigit():          # an IP address, not a name
        return None
    try:
        d.encode("ascii")
    except UnicodeEncodeError:
        return None
    return d


def parse_line(line: str) -> str | None:
    """One line of hosts, AdBlock, dnsmasq, unbound or plain-domain format."""
    line = line.strip()
    if not line or line[0] in "#!;[":
        return None
    line = line.split("#", 1)[0].strip()
    if line.startswith("@@"):         # AdBlock exception rule
        return None
    m = re.match(r"^\|\|([^/^$]+)\^(\$.*)?$", line)          # ||ads.example.com^
    if m:
        if m.group(2) and m.group(2) not in ("$important", "$all"):
            return None               # rules with options are browser-only
        return normalize(m.group(1))
    m = re.match(r"^(?:address|server|local)=/([^/]+)/", line)  # dnsmasq
    if m:
        return normalize(m.group(1))
    m = re.match(r'^local-zone:\s*"?([^"\s]+)"?\s+\w+', line)  # unbound
    if m:
        return normalize(m.group(1))
    parts = line.split()
    if len(parts) >= 2 and parts[0] in _SINK_IPS:              # hosts file
        return normalize(parts[1])
    if len(parts) == 1:
        return normalize(parts[0])
    return None


def parse(text: str) -> set[str]:
    return {d for d in map(parse_line, text.splitlines()) if d}


def parents(domain: str) -> Iterable[str]:
    """ads.tracker.example.com -> tracker.example.com, example.com (not the bare TLD)."""
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])


def is_blocked(domain: str, blocked: set[str], allowed: set[str] = frozenset()) -> bool:
    """Blocking a domain blocks its subdomains; an allowlist entry wins over a block on a parent."""
    d = normalize(domain)
    if d is None:
        return False
    for name in (d, *parents(d)):
        if name in allowed:
            return False
        if name in blocked:
            return True
    return False


def compress(domains: set[str]) -> set[str]:
    """Drop entries already covered by a blocked parent domain."""
    return {d for d in domains if not any(p in domains for p in parents(d))}


def build(texts: Iterable[str], allow: Iterable[str] = (), compress_tree: bool = True) -> set[str]:
    blocked: set[str] = set()
    for t in texts:
        blocked |= parse(t)
    allowed = {d for d in map(normalize, allow) if d}
    # keep a blocked parent even if a child is allowed; is_blocked() handles that case at lookup time
    blocked -= allowed
    return compress(blocked) if compress_tree else blocked


FORMATS = {
    "hosts": lambda d: f"0.0.0.0 {d}",
    "adblock": lambda d: f"||{d}^",
    "dnsmasq": lambda d: f"local=/{d}/",
    "unbound": lambda d: f'local-zone: "{d}" always_nxdomain',
    "plain": lambda d: d,
}


def render(domains: set[str], fmt: str, header: str = "") -> str:
    line = FORMATS[fmt]
    comment = "!" if fmt == "adblock" else "#"
    head = "".join(f"{comment} {h}\n" for h in header.splitlines()) if header else ""
    return head + "".join(line(d) + "\n" for d in sorted(domains, key=lambda x: x.split(".")[::-1]))
