import os
import re
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from csf_backend.ip_utils import extract_ips


LOG_FILES = ["/var/log/lfd.log", "/var/log/auth.log", "/var/log/syslog"]
GEOIP_LOOKUP_LIMIT = 100
GEOIP_REFRESH_SECONDS = 300
_GEOIP_CACHE = {}
_GEOIP_LAST_LOOKUP = 0.0
_GEOIP_LOCK = threading.Lock()


def _lookup_countries(ips):
    """Fill country data for a bounded set of IPs using the persistent batch cache."""
    global _GEOIP_LAST_LOOKUP
    candidates = [ip for ip in ips if ip not in _GEOIP_CACHE][:GEOIP_LOOKUP_LIMIT]
    now = time.monotonic()
    if candidates and now - _GEOIP_LAST_LOOKUP >= GEOIP_REFRESH_SECONDS:
        with _GEOIP_LOCK:
            now = time.monotonic()
            candidates = [ip for ip in ips if ip not in _GEOIP_CACHE][:GEOIP_LOOKUP_LIMIT]
            if candidates and now - _GEOIP_LAST_LOOKUP >= GEOIP_REFRESH_SECONDS:
                _GEOIP_LAST_LOOKUP = now
                try:
                    from csf_backend import geoip_map
                    results = geoip_map.lookup_batch(candidates)
                    for ip, geo in (results or {}).items():
                        code = (geo or {}).get("country_code", "")
                        if code:
                            _GEOIP_CACHE[ip] = code.upper()
                    if len(_GEOIP_CACHE) > 5000:
                        for old_ip in list(_GEOIP_CACHE)[:1000]:
                            _GEOIP_CACHE.pop(old_ip, None)
                except Exception:
                    # Analytics must remain available when the GeoIP service is unavailable.
                    pass
    return _GEOIP_CACHE


def _read_tail(path, max_lines=10000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            chunk = min(size, max_lines * 300)
            f.seek(max(0, size - chunk))
            data = f.read().decode("utf-8", errors="replace")
            return data.splitlines()[-max_lines:]
    except OSError:
        return []


def get_analytics(hours=24):
    ip_counter = Counter()
    country_counter = Counter()
    attack_types = Counter()
    ip_countries = {}
    ip_reasons = defaultdict(list)
    hourly = defaultdict(int)

    now = datetime.now()
    cutoff = now - timedelta(hours=hours)

    for path in LOG_FILES:
        for line in _read_tail(path):
            is_block = False
            if any(kw in line for kw in ("Blocked", "BLOCK", "block", "Failed password",
                                          "Failed SSH", "SYN flood", "Invalid user",
                                          "authentication failure")):
                is_block = True

            if not is_block:
                continue

            ips = extract_ips(line)
            country_match = re.search(r'\(([A-Z]{2})/', line)
            country = country_match.group(1) if country_match else ""

            # Classify attack type
            if "Failed password" in line or "Failed SSH" in line or "sshd" in line.lower():
                atype = "SSH Brute-Force"
            elif "SYN flood" in line:
                atype = "SYN Flood"
            elif "Invalid user" in line:
                atype = "Invalid User"
            elif "port scan" in line.lower() or "PS_LIMIT" in line:
                atype = "Port Scan"
            elif "CT_LIMIT" in line:
                atype = "Connection Flood"
            elif "distributed" in line.lower():
                atype = "Distributed Attack"
            elif "authentication failure" in line:
                atype = "Auth Failure"
            else:
                atype = "Other Block"

            attack_types[atype] += 1

            for ip in ips[:1]:
                ip_counter[ip] += 1
                if country:
                    ip_countries[ip] = country
                    country_counter[country] += 1
                reason = line.strip()
                if len(reason) > 120:
                    reason = reason[:120] + "..."
                if len(ip_reasons[ip]) < 3:
                    ip_reasons[ip].append(reason)

            # Hourly bucket
            ts_match = re.match(r'^(\w{3}\s+\d+\s+\d{2}:\d{2})', line)
            if ts_match:
                try:
                    ts = datetime.strptime(f"{now.year} {ts_match.group(1)}", "%Y %b %d %H:%M")
                    if ts > now:
                        ts = ts.replace(year=now.year - 1)
                    if ts >= cutoff:
                        hourly[ts.strftime("%H:00")] += 1
                except ValueError:
                    pass

    # Log annotations are preferred, with bounded cached GeoIP enrichment as a fallback.
    missing_country_ips = [ip for ip, _ in ip_counter.most_common(GEOIP_LOOKUP_LIMIT)
                           if ip not in ip_countries]
    for ip, country in _lookup_countries(missing_country_ips).items():
        ip_countries.setdefault(ip, country)

    country_counter = Counter()
    for ip, count in ip_counter.items():
        country = ip_countries.get(ip, "")
        if country:
            country_counter[country] += count

    # Top 20 attackers
    top_ips = []
    for ip, count in ip_counter.most_common(20):
        top_ips.append({
            "ip": ip,
            "count": count,
            "country": ip_countries.get(ip, ""),
            "reasons": ip_reasons.get(ip, []),
        })

    # Top 15 countries
    top_countries = []
    country_names = {
        "CN": "China", "RU": "Russia", "US": "United States", "BR": "Brazil",
        "IN": "India", "DE": "Germany", "NL": "Netherlands", "KR": "South Korea",
        "FR": "France", "GB": "United Kingdom", "VN": "Vietnam", "ID": "Indonesia",
        "JP": "Japan", "TW": "Taiwan", "UA": "Ukraine", "RO": "Romania",
        "PK": "Pakistan", "BD": "Bangladesh", "IR": "Iran", "TR": "Turkey",
        "TH": "Thailand", "PH": "Philippines", "AR": "Argentina", "MX": "Mexico",
        "IT": "Italy", "ES": "Spain", "PL": "Poland", "CO": "Colombia",
        "SG": "Singapore", "HK": "Hong Kong", "AD": "Andorra", "NG": "Nigeria",
        "EG": "Egypt", "ZA": "South Africa", "SE": "Sweden", "CA": "Canada",
        "AU": "Australia", "MY": "Malaysia", "KP": "North Korea", "SA": "Saudi Arabia",
    }
    for cc, count in country_counter.most_common(15):
        top_countries.append({
            "code": cc,
            "name": country_names.get(cc, cc),
            "count": count,
        })

    # Attack type breakdown
    type_list = [{"type": t, "count": c} for t, c in attack_types.most_common()]

    # Hourly heatmap (24 hours)
    hour_data = []
    for h in range(24):
        key = f"{h:02d}:00"
        hour_data.append({"hour": key, "count": hourly.get(key, 0)})

    total_attacks = sum(ip_counter.values())

    return {
        "top_ips": top_ips,
        "top_countries": top_countries,
        "attack_types": type_list,
        "hourly": hour_data,
        "total_attacks": total_attacks,
        "unique_ips": len(ip_counter),
        "unique_countries": len(country_counter),
        "hours": hours,
    }
