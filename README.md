# dns-sinkhole

Block ads, trackers and malware for every app on your machine (or your whole home network) at the DNS level, like a tiny Pi-hole. Two parts:

1. **`build`**: merge blocklists written in any common format (hosts files, AdBlock `||domain^`, dnsmasq, unbound, plain domains), throw out junk, apply your allowlist, drop subdomains already covered by a parent, and write one clean list in the format you need.
2. **`serve`**: a DNS server. Blocked names get `0.0.0.0` (or NXDOMAIN) straight away and never leave your machine; everything else is forwarded to a real resolver such as 1.1.1.1.

Pure Python standard library, no dependencies. Inspired by [HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists) and Pi-hole; this is a small learning project written from scratch. The DNS wire format (RFC 1035) is parsed by hand in `sinkhole/dns.py`.

## Quick start

```bash
git clone https://github.com/urstrulyrammukesh/dns-sinkhole && cd dns-sinkhole

# 1. one clean list from several sources (files or URLs)
python -m sinkhole build \
  -i examples/starter-blocklist.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt \
  -a examples/allowlist.txt -f plain -o blocked.txt

# 2. run the server (port 5353 needs no root)
python -m sinkhole serve -l blocked.txt -a examples/allowlist.txt

# 3. in another terminal
python -m sinkhole query ads.doubleclick.net    # -> 0.0.0.0
python -m sinkhole query github.com             # -> the real address
dig @127.0.0.1 -p 5353 github.com               # works with dig too
```

Server log, and the summary you get when you stop it with Ctrl+C:

```text
dns-sinkhole listening on 127.0.0.1:5353 (6 blocked domains, upstream 1.1.1.1)
BLOCK    127.0.0.1       A     ads.doubleclick.net
ok       127.0.0.1       A     github.com

stopped after 1 s
2 queries, 1 blocked (50%), 1 forwarded, 0 upstream failures
      1  ads.doubleclick.net
```

To use it for real, run it on port 53 (`sudo ... serve --port 53 --host 0.0.0.0`) and set that machine as the DNS server in your OS or router.

## Commands

| Command | What it does |
|---|---|
| `build -i SRC... [-a ALLOW...] [-f hosts\|adblock\|dnsmasq\|unbound\|plain] [-o FILE]` | merge, clean and convert lists |
| `check DOMAIN... -l LIST... [-a ALLOW...]` | say whether each domain would be blocked (exit 1 if any is) |
| `serve -l LIST... [--port 5353] [--upstream 1.1.1.1:53] [--mode null\|nxdomain]` | run the DNS server |
| `query NAME [--server 127.0.0.1] [--port 5353] [--aaaa]` | a tiny `dig` |

## How blocking decides

Blocking `example.com` also blocks every subdomain (`ads.example.com`, `a.b.example.com`). For each query the name is checked from most to least specific, and the first match wins: an allowlisted `login.example.com` gets through even though `example.com` is blocked, and a blocked `ads.login.example.com` stays blocked even if `example.com` is allowed.

For blocked `A`/`AAAA` queries the reply is `0.0.0.0` / `::`, so apps fail fast instead of waiting; other types (like `HTTPS`) get an empty answer. `--mode nxdomain` answers "no such domain" instead.

## Tests

```bash
python -m unittest discover -s tests -t . -v
```

The server tests start a real UDP server and a fake upstream on localhost, so they run offline.

## License

MIT. Blocklists you download keep their own licenses.
