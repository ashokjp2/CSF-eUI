"""Do csf's country ipsets fit inside LF_IPSET_MAXELEM?

With LF_IPSET = "1", csf loads every country named in the CC_* lists into its own
ipset (cc_xx for IPv4, cc_6_xx for IPv6) from /var/lib/csf/zone/xx.zone and
xx.zone6, one entry per line. An ipset refuses entries past its maxelem, and
`csf --initup` then spins without finishing. Seen at boot with
CC_ALLOW_PORTS = "IN,US,...": the US zone has about 133k ranges, against the
default limit of 65536.

Read-only: this module only reads csf's zone files and never imports csf_wrapper,
so csf_wrapper.save_csf_conf can use it without a circular import.
"""
import os
import re

ZONE_DIR = "/var/lib/csf/zone"
CC_KEYS = ("CC_DENY", "CC_ALLOW", "CC_ALLOW_FILTER", "CC_ALLOW_PORTS", "CC_DENY_PORTS", "CC_ALLOW_SMTPAUTH")
DEFAULT_MAXELEM = 65536
# A country whose zone file has not been downloaded yet could be large; csf
# downloads it on the next start, so leave room. maxelem is only a cap: the
# kernel grows the set as entries arrive, so a high value costs nothing.
UNKNOWN_ZONE_FLOOR = 262144

_count_cache = {}


def country_codes(conf):
    """Two-letter country codes csf will load as ipsets (ASNs like AS1234 are skipped)."""
    codes = set()
    for key in CC_KEYS:
        for raw in str(conf.get(key, "")).split(","):
            code = raw.strip().lower()
            if re.fullmatch(r"[a-z]{2}", code):
                codes.add(code)
    return sorted(codes)


def _count_entries(path):
    """Non-blank, non-comment lines in a zone file, or None if it does not exist. Cached by mtime/size."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    hit = _count_cache.get(path)
    if hit and hit[0] == key:
        return hit[1]
    n = 0
    try:
        with open(path, "rb") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith(b"#"):
                    n += 1
    except OSError:
        return None
    _count_cache[path] = (key, n)
    return n


def current_maxelem(conf):
    try:
        value = int(str(conf.get("LF_IPSET_MAXELEM", "")).strip() or DEFAULT_MAXELEM)
        return value if value > 0 else DEFAULT_MAXELEM
    except ValueError:
        return DEFAULT_MAXELEM


def recommended_for(entries):
    """Next power of two with 25% headroom, never below the csf default."""
    target = max(DEFAULT_MAXELEM, int(entries * 1.25))
    value = DEFAULT_MAXELEM
    while value < target:
        value *= 2
    return value


def check(conf):
    """Capacity report for the dashboard and Country Blocks page.

    Returns {"enabled", "maxelem", "sets": [...], "over": [...], "unknown": [...],
    "largest": {...} or None, "recommended": int, "no_ipset": [...]}. "over" is only
    filled when LF_IPSET is on, since without ipsets csf uses plain iptables rules
    instead. "no_ipset" lists the countries loaded that way: one iptables rule per
    range (thousands per country), which keeps lfd at full CPU for minutes on every
    start or CC_INTERVAL refresh and makes every packet walk all those rules.
    """
    enabled = str(conf.get("LF_IPSET", "0")).strip() == "1"
    maxelem = current_maxelem(conf)
    sets, unknown = [], []
    for code in country_codes(conf):
        for family, suffix in (("IPv4", "zone"), ("IPv6", "zone6")):
            n = _count_entries(os.path.join(ZONE_DIR, f"{code}.{suffix}"))
            if n is None:
                if family == "IPv4":
                    unknown.append(code.upper())
                continue
            sets.append({"country": code.upper(), "family": family, "entries": n})
    largest = max(sets, key=lambda s: s["entries"]) if sets else None
    over = [s for s in sets if s["entries"] > maxelem] if enabled else []
    over.sort(key=lambda s: -s["entries"])
    recommended = recommended_for(largest["entries"]) if over else maxelem
    return {
        "enabled": enabled,
        "maxelem": maxelem,
        "sets": sets,
        "over": over,
        "unknown": unknown,
        "largest": largest,
        "recommended": max(recommended, maxelem),
        "no_ipset": [] if enabled else [c.upper() for c in country_codes(conf)],
    }


def required_maxelem(conf):
    """Smallest LF_IPSET_MAXELEM this config needs, or None when no change is needed.

    Never lowers the current value. Countries whose zone is not downloaded yet
    get UNKNOWN_ZONE_FLOOR so csf's first start after adding them cannot hang.
    """
    if str(conf.get("LF_IPSET", "0")).strip() != "1":
        return None
    report = check(conf)
    need = report["maxelem"]
    if report["largest"] and report["largest"]["entries"] > need:
        need = recommended_for(report["largest"]["entries"])
    if report["unknown"]:
        need = max(need, UNKNOWN_ZONE_FLOOR)
    return need if need > report["maxelem"] else None
