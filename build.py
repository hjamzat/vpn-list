#!/usr/bin/env python3
"""Build GL.iNet VPN policy lists from recipes in recipes/.

Each recipe line is one source, one domain or one IPv4 CIDR; a leading "-"
excludes it instead. "#" starts a comment. Sources:

  itdog:<path>   itdoginfo/allow-domains <path>.lst (domains or subnets)
  v2fly:<tag>    v2fly/domain-list-community tag, includes resolved;
                 regexp/keyword entries and @ads entries are skipped
  geoip:<cc>     Loyalsoldier/geoip country list (IPv4 only)
  url:<url>      any plain list, one domain or CIDR per line
  list:<file>    an output built earlier in this run (e.g. -list:list.txt)

A domain covers all its subdomains (dnsmasq semantics on GL.iNet). Whole
TLDs (single labels) are kept only when written literally in a recipe.
The build fails, and nothing is published, if a source cannot be fetched or
is empty, or if an output shrinks by more than MAX_SHRINK (set
ALLOW_SHRINK=1 to accept a big drop on purpose).
"""
import ipaddress
import os
import re
import sys
import time
import urllib.request

RECIPES = [("recipes/tunnel.txt", "list.txt"), ("recipes/direct.txt", "direct.txt")]
ITDOG = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/"
V2FLY = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
GEOIP = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/"
MAX_SHRINK = 0.15
MIN_PREFIX = 8  # refuse anything wider than a /8

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_cache = {}
built = {}
notes = []


def fetch(url):
    if url in _cache:
        return _cache[url]
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vpn-list-build"})
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read().decode("utf-8", "replace")
            _cache[url] = text
            return text
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (attempt + 1))
    sys.exit(f"fetch failed: {url}: {last}")


def read_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        sys.exit(f"cannot read {path}: {e}")


def plain_lines(text):
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield line


def v2fly(tag, want=(), unwanted=(), seen=None):
    """Yield domains of a domain-list-community tag (domain:/full:/plain)."""
    seen = set() if seen is None else seen
    if tag in seen:
        return
    seen.add(tag)
    for line in plain_lines(fetch(V2FLY + tag)):
        parts = line.split()
        body = parts[0]
        attrs = {p[1:] for p in parts[1:] if p.startswith("@")}
        if body.startswith("include:"):
            sub_want = {a for a in attrs if not a.startswith("-")}
            sub_unwanted = {a[1:] for a in attrs if a.startswith("-")}
            yield from v2fly(body[8:], tuple(set(want) | sub_want), tuple(set(unwanted) | sub_unwanted), seen)
            continue
        kind, _, value = body.partition(":") if ":" in body else ("domain", "", body)
        if kind not in ("domain", "full"):
            continue
        if "ads" in attrs or any(a not in attrs for a in want) or any(a in attrs for a in unwanted):
            continue
        yield value


def expand(token):
    """Return the raw entries (strings) of one recipe token."""
    if token.startswith("itdog:"):
        return list(plain_lines(fetch(ITDOG + token[6:] + ".lst")))
    if token.startswith("v2fly:"):
        return list(v2fly(token[6:]))
    if token.startswith("geoip:"):
        return list(plain_lines(fetch(GEOIP + token[6:] + ".txt")))
    if token.startswith("url:"):
        return list(plain_lines(fetch(token[4:])))
    if token.startswith("list:"):
        doms, nets = built[token[5:]]
        return sorted(doms) + [str(n) for n in nets]
    return None  # a literal


def classify(entry, literal):
    """Return ("d", domain) / ("n", network) / None for one raw entry."""
    e = entry.strip().lower().rstrip(".")
    try:
        net = ipaddress.ip_network(e, strict=False)
        if net.version != 4:
            return ("v6", net)
        if net.prefixlen < MIN_PREFIX:
            sys.exit(f"refusing too wide network {net} ({entry})")
        return ("n", net)
    except ValueError:
        pass
    for prefix in ("*.", "."):
        if e.startswith(prefix):
            e = e[len(prefix):]
    if any(ord(c) > 127 for c in e):
        try:
            e = e.encode("idna").decode()
        except UnicodeError:
            return None
    if not DOMAIN_RE.match(e):
        return None
    if "." not in e and not literal:
        return ("tld", e)
    return ("d", e)


def covered(domain, domains):
    parts = domain.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts)))


def build(recipe):
    inc_d, inc_n, exc_d, exc_n = set(), [], set(), []
    for raw in plain_lines(read_file(recipe)):
        exclude = raw.startswith("-")
        token = raw[1:].strip() if exclude else raw
        entries = expand(token)
        literal = entries is None
        if literal:
            entries = [token]
        elif not entries:
            sys.exit(f"{recipe}: source is empty: {token}")
        skipped = {"tld": 0, "v6": 0, "bad": 0}
        for entry in entries:
            c = classify(entry, literal) or ("bad", None)
            if c[0] in skipped:
                if literal:
                    sys.exit(f"{recipe}: unusable literal: {token}")
                skipped[c[0]] += 1
                continue
            if c[0] == "d":
                (exc_d if exclude else inc_d).add(c[1])
            else:
                (exc_n if exclude else inc_n).append(c[1])
        if any(skipped.values()):
            what = ", ".join(f"{n} {k}" for k, n in skipped.items() if n)
            notes.append(f"{recipe}: {token}: skipped {what} (tld = whole zone, v6 = IPv6)")
    doms = {d for d in inc_d if not covered(d, exc_d)}
    if len(doms) < len(inc_d):
        notes.append(f"{recipe}: exclusions removed {len(inc_d) - len(doms)} domains")
    for e in sorted(exc_d):
        parent = next((".".join(e.split(".")[i:]) for i in range(1, e.count(".") + 1) if ".".join(e.split(".")[i:]) in doms), None)
        if parent:
            notes.append(f"{recipe}: cannot exclude {e}: its parent {parent} stays included")
    doms = {d for d in doms if not any(".".join(d.split(".")[i:]) in doms for i in range(1, d.count(".") + 1))}
    nets = list(ipaddress.collapse_addresses(inc_n))
    before = sum(n.num_addresses for n in nets)
    for ex in ipaddress.collapse_addresses(exc_n):
        nxt = []
        for n in nets:
            if n.overlaps(ex):
                nxt.extend(n.address_exclude(ex) if ex.subnet_of(n) else ([] if n.subnet_of(ex) else [n]))
            else:
                nxt.append(n)
        nets = list(ipaddress.collapse_addresses(nxt))
    after = sum(n.num_addresses for n in nets)
    if after < before:
        notes.append(f"{recipe}: exclusions removed {before - after:,} IPv4 addresses")
    return doms, nets


def main():
    allow_shrink = os.environ.get("ALLOW_SHRINK") == "1"
    summary, failed = [], False
    for recipe, out in RECIPES:
        doms, nets = build(recipe)
        built[out] = (doms, nets)
        lines = sorted(doms) + [str(n) for n in sorted(nets)]
        old = set(plain_lines(read_file(out))) if os.path.exists(out) else set()
        new = set(lines)
        added, removed = sorted(new - old), sorted(old - new)
        addrs = sum(n.num_addresses for n in nets)
        summary.append(f"{out}: {len(doms)} domains, {len(nets)} subnets ({addrs:,} addresses); +{len(added)} -{len(removed)}")
        for sign, items in (("+", added), ("-", removed)):
            if items and old:
                shown = " ".join(items[:30]) + (f" … (+{len(items) - 30})" if len(items) > 30 else "")
                summary.append(f"  {sign} {shown}")
        if old and len(new) < len(old) * (1 - MAX_SHRINK) and not allow_shrink:
            summary.append(f"  REFUSED: {out} would shrink from {len(old)} to {len(new)} lines")
            failed = True
            continue
        try:
            with open(out, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except OSError as e:
            sys.exit(f"cannot write {out}: {e}")
    print("\n".join(summary + notes))
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
