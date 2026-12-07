"""Active protection that CSF/lfd cannot provide on a Docker/Coolify host.

* Web-probe shield: reads the reverse proxy's (Traefik / coolify-proxy) access log and
  blocks IPs that probe for secrets and admin panels (/.env, /.git, wp-login on a
  non-WordPress site ...) or flood 404s. CSF never sees this traffic.
* Tripwire ports: unused ports only scanners touch; any connection puts the source in a
  kernel ipset that is dropped everywhere (no daemon, instant).
* Docker default-deny: published container ports obey CSF's TCP_IN/UDP_IN instead of
  bypassing the firewall through Docker's FORWARD/DNAT path.

Enforcement uses ipsets dropped in INPUT (host) *and* DOCKER-USER (containers). Rules are
kept in a managed block of /etc/csf/csfpost.sh so they come back after every csf restart,
and are applied immediately by running that same block.
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque

CONF_PATH = "/etc/csfv2/shield.json"
STATE_PATH = "/var/lib/csfv2/shield_state.json"
EVENTS_PATH = "/var/lib/csfv2/shield_events.json"
CSFPOST_PATH = "/etc/csf/csfpost.sh"
CSF_CONF = "/etc/csf/csf.conf"
CSF_ALLOW = "/etc/csf/csf.allow"
CSF_IGNORE = "/etc/csf/csf.ignore"
UI_ALLOW = "/etc/csfv2/ui.allow"

SET_WEB = "csfv2_webprobe"
SET_TRIP = "csfv2_tripwire"
SET_TRUST = "csfv2_trusted"
DOCKER_CHAIN = "CSFV2-DOCKER"
BLOCK_BEGIN = "# csfv2-shield begin"
BLOCK_END = "# csfv2-shield end"
MAX_EVENTS = 500
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10")
PRIVATE_NETS6 = ("::1/128", "fc00::/7", "fe80::/10")
DEFAULT_LOGS = ("/data/coolify/proxy/access.log", "/data/coolify/proxy/access.json",
                "/var/log/traefik/access.log", "/var/log/traefik/access.json")
PROXY_CONTAINERS = re.compile(r"^(coolify-proxy|traefik)", re.I)

# Published Cloudflare edge ranges (https://www.cloudflare.com/ips/). Requests arriving from
# these are proxied visitors: blocking the edge IP would cut off every visitor, so skip them.
CLOUDFLARE = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32"))

DEFAULTS = {
    "webprobe": {
        "mode": "detect",          # off | detect | block
        "probe_hits": 3,           # signature hits within the window
        "notfound_hits": 40,       # plain 404s within the window
        "window": 300,
        "block_seconds": 3600,
        "repeat_block_seconds": 86400,
        "log_path": "",
        "ignore_hosts": [],
        "share_fleet": False,
    },
    "tripwire": {
        "enabled": False,
        "ports": [23, 135, 445, 1433, 3389, 5900],
        "block_seconds": 86400,
        "share_fleet": False,
    },
    "docker_deny": {
        "enabled": False,
        "extra_ports": [],         # published ports to keep open even if not in TCP_IN/UDP_IN
    },
}

# Probes that are hostile whatever the response code.
ALWAYS_PATTERNS = [
    r"/\.env(?:[./~?]|$)", r"/\.git(?:/|$)", r"/\.(?:aws|ssh|svn|hg|docker)(?:/|$)", r"/\.ds_store$",
    r"/\.htpasswd", r"(?:\.\./){2,}|(?:%2e%2e(?:%2f|/)){2,}", r"/etc/passwd", r"/proc/self/environ",
    r"/vendor/phpunit/", r"eval-stdin\.php", r"\$\{jndi:", r"/cgi-bin/.*(?:/bin/|\.sh\b|;)",
    r"/boaform/", r"/hnap1", r"/shell\?", r"/wp-config\.php", r"/config\.json\.bak", r"/_ignition/execute",
    r"/sftp-config\.json", r"/\.vscode/", r"/server\.key$", r"/id_rsa", r"/docker-compose\.ya?ml$",
]
# Probes that only count when the site answered 4xx (so a real WordPress/phpMyAdmin is safe).
NOTFOUND_PATTERNS = [
    r"/wp-login\.php", r"/xmlrpc\.php", r"/wp-(?:admin|includes|content)/", r"/wordpress/", r"/phpmyadmin",
    r"/pma/", r"/myadmin", r"/adminer", r"/administrator/", r"/admin\.php", r"/setup\.php", r"/install\.php",
    r"/actuator", r"/server-status", r"/solr/", r"/manager/html", r"/owa/", r"/autodiscover/", r"/telescope",
    r"/_profiler", r"/console(?:/|$)", r"/(?:backup|db|dump|site|www|database)\.(?:zip|tar|tgz|tar\.gz|sql|rar)$",
    r"\.(?:sql|bak|old|swp|save)$", r"\.php\d?$", r"/cgi-bin/", r"/(?:remote|login)\.(?:asp|aspx|jsp|cgi)$",
]
_ALWAYS = [re.compile(p, re.I) for p in ALWAYS_PATTERNS]
_NOTFOUND = [re.compile(p, re.I) for p in NOTFOUND_PATTERNS]
_CLF = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) ')
_DOCKER_TS = re.compile(r"^(\d{4}-\d\d-\d\dT[\d:.]+Z) ")

_lock = threading.RLock()
_hits = defaultdict(deque)         # ip -> deque[(ts, kind, path, host)]
_last_trust_refresh = 0
_known_trip = None                 # tripwire members already reported


# ---------------------------------------------------------------- helpers

def _run(args, timeout=20, input_text=None):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=input_text)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _atomic_write(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".shield-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def ipset_available():
    return bool(shutil.which("ipset"))


def _csf_setting(key):
    try:
        with open(CSF_CONF) as f:
            for line in f:
                m = re.match(r'^%s\s*=\s*"(.*)"' % re.escape(key), line.strip())
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""


def _ports_from_csv(value):
    out = []
    for part in str(value or "").split(","):
        part = part.strip()
        if re.fullmatch(r"\d{1,5}(?::\d{1,5})?", part):
            out.append(part)
    return out


def _chain_exists(binary, chain):
    return _run([binary, "-n", "-L", chain])[0] == 0


# ---------------------------------------------------------------- config / events

def load_config():
    data = _read_json(CONF_PATH, {})
    conf = {}
    for section, defaults in DEFAULTS.items():
        merged = dict(defaults)
        merged.update({k: v for k, v in (data.get(section) or {}).items() if k in defaults})
        conf[section] = merged
    return conf


def _clean_ports(values, allow_ranges=False):
    out = []
    for v in values if isinstance(values, list) else str(values or "").replace(" ", ",").split(","):
        v = str(v).strip()
        if not v:
            continue
        if allow_ranges and re.fullmatch(r"\d{1,5}:\d{1,5}", v):
            a, b = (int(x) for x in v.split(":"))
            if 0 < a < b <= 65535:
                out.append(f"{a}:{b}")
            continue
        if v.isdigit() and 0 < int(v) <= 65535:
            out.append(int(v) if not allow_ranges else str(int(v)))
    return sorted(set(out), key=lambda p: int(str(p).split(":")[0]))


def save_config(section, values):
    """Validate and store one section. Returns (ok, message, conf)."""
    conf = load_config()
    if section not in DEFAULTS:
        return False, "Unknown section", conf
    cur = dict(conf[section])
    try:
        if section == "webprobe":
            mode = values.get("mode", cur["mode"])
            if mode not in ("off", "detect", "block"):
                return False, "Mode must be off, detect or block", conf
            cur["mode"] = mode
            for key, lo, hi in (("probe_hits", 1, 100), ("notfound_hits", 5, 10000), ("window", 30, 86400),
                                ("block_seconds", 60, 30 * 86400), ("repeat_block_seconds", 60, 365 * 86400)):
                if key in values and str(values[key]).strip() != "":
                    cur[key] = max(lo, min(hi, int(values[key])))
            path = str(values.get("log_path", cur["log_path"]) or "").strip()
            if path and (not re.fullmatch(r"/(?:var/log|data|opt|srv)/[A-Za-z0-9._/-]+", path) or ".." in path):
                return False, "Log path must be a file under /var/log, /data, /opt or /srv", conf
            cur["log_path"] = path
            hosts = values.get("ignore_hosts", cur["ignore_hosts"])
            if isinstance(hosts, str):
                hosts = re.split(r"[\s,]+", hosts)
            cur["ignore_hosts"] = sorted({h.strip().lower() for h in hosts
                                          if re.fullmatch(r"[A-Za-z0-9*.-]{1,253}", h.strip() or "-")})
            cur["share_fleet"] = bool(values.get("share_fleet", cur["share_fleet"]))
        elif section == "tripwire":
            cur["enabled"] = bool(values.get("enabled", cur["enabled"]))
            if "ports" in values:
                cur["ports"] = _clean_ports(values["ports"])
            if values.get("block_seconds"):
                cur["block_seconds"] = max(60, min(30 * 86400, int(values["block_seconds"])))
            cur["share_fleet"] = bool(values.get("share_fleet", cur["share_fleet"]))
            if cur["enabled"]:
                if not cur["ports"]:
                    return False, "Pick at least one tripwire port", conf
                clash = tripwire_conflicts(cur["ports"])
                if clash:
                    return False, "These ports are in use or open in CSF, so they can't be tripwires: " + \
                        ", ".join(f"{p} ({why})" for p, why in clash.items()), conf
                if not ipset_available():
                    return False, "Tripwire ports need the 'ipset' tool (installed automatically on update)", conf
        elif section == "docker_deny":
            cur["enabled"] = bool(values.get("enabled", cur["enabled"]))
            if "extra_ports" in values:
                cur["extra_ports"] = _clean_ports(values["extra_ports"], allow_ranges=True)
            if cur["enabled"] and not _chain_exists("iptables", "DOCKER-USER"):
                return False, "Docker's DOCKER-USER chain was not found (is Docker running with iptables?)", conf
    except (TypeError, ValueError):
        return False, "Invalid number", conf
    data = _read_json(CONF_PATH, {})
    data[section] = cur
    _atomic_write(CONF_PATH, json.dumps(data, indent=2))
    conf[section] = cur
    ok, msg = apply(conf)
    return ok, msg or "Saved", conf


def _record(event):
    with _lock:
        events = _read_json(EVENTS_PATH, [])
        events.append(event)
        _atomic_write(EVENTS_PATH, json.dumps(events[-MAX_EVENTS:]))


def recent_events(kind=None, limit=200):
    events = _read_json(EVENTS_PATH, [])
    if kind:
        events = [e for e in events if e.get("source") == kind]
    return list(reversed(events[-limit:]))


# ---------------------------------------------------------------- trusted / protected IPs

def _list_entries(path):
    """Plain IPs/CIDRs from csf.allow / csf.ignore / ui.allow (advanced rule lines included)."""
    out = []
    try:
        with open(path) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("Include"):
                    continue
                cand = line
                if "|" in line:
                    m = re.search(r"\bs=([0-9a-fA-F:./]+)", line)
                    if not m:
                        continue
                    cand = m.group(1)
                try:
                    net = ipaddress.ip_network(cand.split()[0], strict=False)
                except ValueError:
                    continue
                if net.prefixlen == 0:
                    continue  # s=0/0 rules open a port to everyone; that's not a trusted source
                out.append(net)
    except OSError:
        pass
    return out


def trusted_networks():
    nets = [ipaddress.ip_network(n) for n in PRIVATE_NETS + PRIVATE_NETS6]
    for path in (CSF_ALLOW, CSF_IGNORE, UI_ALLOW):
        nets.extend(_list_entries(path))
    try:
        from csf_backend import auth
        for s in auth.list_sessions():
            for ip in {s.get("last_ip"), s.get("ip")}:
                try:
                    nets.append(ipaddress.ip_network(ip))
                except (TypeError, ValueError):
                    pass
    except Exception:
        pass
    return nets


def is_protected(ip, nets=None):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved \
            or addr.is_unspecified:
        return "private address"
    if any(addr in n for n in CLOUDFLARE):
        return "Cloudflare edge"
    for n in nets if nets is not None else trusted_networks():
        if addr.version == n.version and addr in n:
            return "allow-listed"
    return ""


def refresh_trusted_set(force=False):
    """Mirror trusted networks into the csfv2_trusted ipsets (tripwire never fires for them)."""
    global _last_trust_refresh
    if not ipset_available() or (not force and time.time() - _last_trust_refresh < 300):
        return
    _last_trust_refresh = time.time()
    nets = trusted_networks()
    for family, suffix, version in (("inet", "", 4), ("inet6", "6", 6)):
        name, tmp = SET_TRUST + suffix, SET_TRUST + suffix + "_tmp"
        lines = [f"create {tmp} hash:net family {family} -exist", f"flush {tmp}"]
        lines += [f"add {tmp} {n} -exist" for n in {str(n) for n in nets if n.version == version}]
        lines += [f"create {name} hash:net family {family} -exist", f"swap {tmp} {name}", f"destroy {tmp}"]
        _run(["ipset", "restore"], input_text="\n".join(lines) + "\n")


# ---------------------------------------------------------------- enforcement (csfpost block)

NEW_ONLY = "-m conntrack --ctstate NEW "


def _drop_spec(name, new_only):
    return f"{NEW_ONLY if new_only else ''}-m set --match-set {name} src -j DROP"


def _set_rules_sh(base, new_only=False):
    """Shell lines: create a timeout ipset pair and drop its members in INPUT and DOCKER-USER.
    new_only drops only new connections, so a forged source can't cut the server's own
    outbound traffic to that address (replies are ESTABLISHED)."""
    sh = [f"ipset create -exist {base} hash:net family inet timeout 3600",
          f"ipset create -exist {base}6 hash:net family inet6 timeout 3600"]
    for binary, name in (("iptables", base), ("ip6tables", base + "6")):
        spec = _drop_spec(name, new_only)
        sh.append(f"for c in INPUT DOCKER-USER; do {binary} -n -L $c >/dev/null 2>&1 || continue; "
                  f"{binary} -D $c {spec} 2>/dev/null; {binary} -I $c 1 {spec}; done")
    return sh


def build_block(conf):
    """The managed csfpost.sh block for the current config ('' when nothing is enabled)."""
    web = conf["webprobe"]["mode"] == "block"
    trip = conf["tripwire"]["enabled"] and conf["tripwire"]["ports"]
    deny = conf["docker_deny"]["enabled"]
    if not (web or trip or deny):
        return ""
    sh = [BLOCK_BEGIN, "# Managed by CSF-eUI (Shield page). Edits here are overwritten."]
    if web or trip:
        sh.append("if command -v ipset >/dev/null 2>&1; then")
        sh += ["  " + line for line in (
            f"ipset create -exist {SET_TRUST} hash:net family inet",
            f"ipset create -exist {SET_TRUST}6 hash:net family inet6")]
        if web:
            sh += ["  " + line for line in _set_rules_sh(SET_WEB)]
        if trip:
            ports = ",".join(str(p) for p in conf["tripwire"]["ports"][:15])
            secs = int(conf["tripwire"]["block_seconds"])
            # TCP only: a SYN to a closed port needs no service, and UDP sources are trivially forged.
            sh += [f"  ipset create -exist {SET_TRIP} hash:net family inet timeout 3600",
                   f"  ipset create -exist {SET_TRIP}6 hash:net family inet6 timeout 3600"]
            for binary, sfx in (("iptables", ""), ("ip6tables", "6")):
                rule = (f"INPUT -p tcp --syn -m multiport --dports {ports} -m set ! --match-set {SET_TRUST}{sfx} src "
                        f"-j SET --add-set {SET_TRIP}{sfx} src --exist --timeout {secs}")
                sh.append(f"  {binary} -C {rule} 2>/dev/null || {binary} -I {rule}")
            # Inserted after the SET rules so the DROP for already-caught sources sits above them.
            sh += ["  " + line for line in _set_rules_sh(SET_TRIP, new_only=True)]
        sh.append("fi")
    if deny:
        extra = ",".join(str(p) for p in conf["docker_deny"]["extra_ports"])
        sh += [
            "if iptables -n -L DOCKER-USER >/dev/null 2>&1; then",
            f"  iptables -N {DOCKER_CHAIN} 2>/dev/null; iptables -F {DOCKER_CHAIN}",
            *[f"  iptables -A {DOCKER_CHAIN} -s {n} -j RETURN" for n in PRIVATE_NETS],
            f"  command -v ipset >/dev/null 2>&1 && ipset create -exist {SET_TRUST} hash:net family inet && "
            f"iptables -A {DOCKER_CHAIN} -m set --match-set {SET_TRUST} src -j RETURN",
            f"  for proto in tcp udp; do",
            f"    key=$(echo $proto | tr a-z A-Z)_IN",
            f"    list=$(sed -n \"s/^$key *= *\\\"\\([^\\\"]*\\)\\\".*/\\1/p\" {CSF_CONF})",
            f"    [ $proto = tcp ] && list=\"$list,{extra}\"",
            "    for p in $(echo \"$list\" | tr ',' ' '); do",
            "      case \"$p\" in ''|*[!0-9:]*) continue ;; esac",
            f"      iptables -A {DOCKER_CHAIN} -p $proto -m conntrack --ctorigdstport \"$p\" -j RETURN",
            "    done",
            "  done",
            f"  iptables -A {DOCKER_CHAIN} -j DROP",
            f"  iptables -C DOCKER-USER -m conntrack --ctstate DNAT --ctdir ORIGINAL -j {DOCKER_CHAIN} 2>/dev/null || "
            f"iptables -I DOCKER-USER -m conntrack --ctstate DNAT --ctdir ORIGINAL -j {DOCKER_CHAIN}",
            "fi",
        ]
    sh.append(BLOCK_END)
    return "\n".join(sh) + "\n"


def _teardown_sh(conf):
    """Remove every rule this module may have added; destroy sets of disabled features."""
    sh = []
    for binary, sfx in (("iptables", ""), ("ip6tables", "6")):
        for base, new_only in ((SET_WEB, False), (SET_TRIP, True)):
            sh.append(f"for c in INPUT DOCKER-USER; do while {binary} -D $c {_drop_spec(base + sfx, new_only)} "
                      f"2>/dev/null; do :; done; done")
        # Tripwire SET rules: delete by listing (ports may have changed since they were added).
        sh.append(f"{binary} -S INPUT 2>/dev/null | grep -- '--add-set {SET_TRIP}{sfx} ' | sed 's/^-A /-D /' | "
                  f"while read -r r; do eval {binary} $r; done")
    sh.append(f"while iptables -D DOCKER-USER -m conntrack --ctstate DNAT --ctdir ORIGINAL -j {DOCKER_CHAIN} 2>/dev/null; do :; done")
    sh.append(f"iptables -F {DOCKER_CHAIN} 2>/dev/null; iptables -X {DOCKER_CHAIN} 2>/dev/null")
    if conf["webprobe"]["mode"] != "block":
        sh.append(f"ipset destroy {SET_WEB} 2>/dev/null; ipset destroy {SET_WEB}6 2>/dev/null")
    if not conf["tripwire"]["enabled"]:
        sh.append(f"ipset destroy {SET_TRIP} 2>/dev/null; ipset destroy {SET_TRIP}6 2>/dev/null")
    sh.append("true")
    return "\n".join(sh) + "\n"


def _write_csfpost(block):
    try:
        with open(CSFPOST_PATH) as f:
            content = f.read()
    except OSError:
        content = "#!/bin/sh\n"
    pattern = re.compile(re.escape(BLOCK_BEGIN) + r".*?" + re.escape(BLOCK_END) + r"\n?", re.S)
    content = pattern.sub("", content)
    if block:
        content = content.rstrip("\n") + "\n" + block
    if not content.startswith("#!"):
        content = "#!/bin/sh\n" + content
    _atomic_write(CSFPOST_PATH, content, 0o700)


def apply(conf=None):
    """Write the csfpost block and make the live firewall match it. Returns (ok, message)."""
    conf = conf or load_config()
    block = build_block(conf)
    try:
        _write_csfpost(block)
    except OSError as e:
        return False, f"Could not write csfpost.sh: {e}"
    if not shutil.which("iptables"):
        return True, "Saved (iptables not available here, so nothing was applied)"
    refresh_trusted_set(force=True)
    _rc, out = _run(["/bin/sh", "-c", _teardown_sh(conf) + block])
    # Verify the IPv4 anchor rule of each enabled feature (IPv6 is best effort).
    checks = []
    if conf["webprobe"]["mode"] == "block":
        checks.append(("web-probe blocking", ["iptables", "-C", "INPUT", "-m", "set", "--match-set", SET_WEB, "src", "-j", "DROP"]))
    if conf["tripwire"]["enabled"]:
        checks.append(("tripwire", ["iptables", "-C", "INPUT"] + _drop_spec(SET_TRIP, True).split()))
    if conf["docker_deny"]["enabled"]:
        checks.append(("Docker default-deny", ["iptables", "-C", "DOCKER-USER", "-m", "conntrack", "--ctstate", "DNAT",
                                               "--ctdir", "ORIGINAL", "-j", DOCKER_CHAIN]))
    failed = [name for name, cmd in checks if _run(cmd)[0] != 0]
    try:
        from csf_backend import drift
        drift.refresh_baseline(["csfpost.sh"])
    except Exception:
        pass
    if failed:
        return False, f"Saved, but {', '.join(failed)} could not be applied: " + out.strip()[-300:]
    return True, "Saved and applied"


# ---------------------------------------------------------------- blocking

def _set_for(base, ip):
    return base + ("6" if ":" in ip else "")


def set_members(base):
    """[{ip, expires_in}] currently in an ipset pair."""
    rows = []
    for name in (base, base + "6"):
        rc, out = _run(["ipset", "save", name])
        if rc != 0:
            continue
        for line in out.splitlines():
            m = re.match(r"^add \S+ (\S+)(?: timeout (\d+))?", line)
            if m:
                rows.append({"ip": m.group(1), "expires_in": int(m.group(2) or 0)})
    rows.sort(key=lambda r: -r["expires_in"])
    return rows


def unblock(base, ip):
    try:
        ipaddress.ip_network(ip, strict=False)
    except ValueError:
        return False
    return _run(["ipset", "del", _set_for(base, ip), ip])[0] == 0


def _fleet_push(ip, seconds, why):
    try:
        from csf_backend import servers
        ids = [s["id"] for s in servers.list_servers()]
        if ids:
            servers.fan_out("temp-deny", ip, ids, comment=f"CSF-eUI {why}", seconds=seconds)
    except Exception:
        pass


def _block(ip, seconds, reason, source, conf, nets):
    why = is_protected(ip, nets)
    if why:
        return f"skipped ({why})"
    if ipset_available() and _run(["ipset", "create", "-exist", _set_for(SET_WEB, ip),
                                   "hash:net", "family", "inet6" if ":" in ip else "inet", "timeout", "3600"])[0] == 0:
        rc, out = _run(["ipset", "add", _set_for(SET_WEB, ip), ip, "timeout", str(int(seconds)), "-exist"])
        if rc != 0:
            return "failed: " + out.strip()[:120]
    else:
        from csf_backend import csf_wrapper
        r = csf_wrapper.temp_deny(ip, int(seconds), "*", f"CSF-eUI web probe: {reason}"[:80])
        if not r.get("success", True):
            return "failed: " + str(r.get("output") or r.get("error") or "")[:120]
    if conf.get("share_fleet"):
        threading.Thread(target=_fleet_push, args=(ip, int(seconds), "web probe"), daemon=True).start()
    return "blocked"


# ---------------------------------------------------------------- log reading / parsing

def _sources(conf):
    path = conf["webprobe"]["log_path"]
    files = [path] if path else [p for p in DEFAULT_LOGS if os.path.isfile(p)]
    files = [p for p in files if os.path.isfile(p)]
    if files:
        return [("file", p) for p in files]
    if not shutil.which("docker"):
        return []
    rc, out = _run(["docker", "ps", "--format", "{{.Names}}"], timeout=10)
    if rc != 0:
        return []
    return [("container", n.strip()) for n in out.splitlines() if PROXY_CONTAINERS.match(n.strip())]


def _read_file(path, state):
    key = "file:" + path
    st = state.setdefault(key, {})
    try:
        info = os.stat(path)
    except OSError:
        return []
    offset = st.get("offset")
    if st.get("inode") != info.st_ino or offset is None or offset > info.st_size:
        offset = max(0, info.st_size - 256 * 1024)
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(4 * 1024 * 1024)
    lines = data.split(b"\n")
    if data and not data.endswith(b"\n"):
        data = data[:len(data) - len(lines[-1])]
        lines = lines[:-1]
    st.update({"inode": info.st_ino, "offset": offset + len(data)})
    return [ln.decode("utf-8", "replace") for ln in lines if ln]


def _read_container(name, state):
    st = state.setdefault("container:" + name, {})
    since = st.get("last_ts")
    args = ["docker", "logs", "--timestamps"]
    args += ["--since", since] if since else ["--tail", "2000"]
    rc, out = _run(args + [name], timeout=20)
    if rc != 0:
        return []
    lines, last = [], since or ""
    for ln in out.splitlines():
        m = _DOCKER_TS.match(ln)
        if not m:
            continue
        ts = m.group(1)
        if since and ts <= since:
            continue
        last = max(last, ts)
        lines.append(ln[m.end():])
    if last:
        st["last_ts"] = last
    return lines


def parse_line(line):
    """-> dict(ip, method, path, status, host) or None. Traefik JSON or common log format."""
    line = line.strip()
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            return None
        ip = d.get("ClientHost") or (d.get("ClientAddr") or "").rsplit(":", 1)[0].strip("[]")
        status = d.get("DownstreamStatus") or d.get("OriginStatus") or 0
        path = d.get("RequestPath") or ""
        if not ip or not path:
            return None
        return {"ip": ip, "method": d.get("RequestMethod", ""), "path": path, "status": int(status or 0),
                "host": str(d.get("RequestHost") or "").lower()}
    m = _CLF.match(line)
    if not m:
        return None
    return {"ip": m.group(1), "method": m.group(2), "path": m.group(3), "status": int(m.group(4)), "host": ""}


def classify(req):
    """'probe', '404' or None for a parsed request."""
    path = req["path"].split("#", 1)[0]
    if any(p.search(path) for p in _ALWAYS):
        return "probe"
    if 400 <= req["status"] < 500:
        if any(p.search(path.split("?", 1)[0]) for p in _NOTFOUND):
            return "probe"
        if req["status"] == 404:
            return "404"
    return None


def _host_ignored(host, patterns):
    host = host.split(":", 1)[0]
    for p in patterns:
        if p.startswith("*.") and (host.endswith(p[1:]) or host == p[2:]):
            return True
        if host == p:
            return True
    return False


def scan_webprobe(conf=None, state=None):
    """Read new proxy log lines, update per-IP counters, block or record offenders."""
    conf = conf or load_config()
    web = conf["webprobe"]
    if web["mode"] == "off":
        return {}
    own_state = state is None
    state = state if state is not None else _read_json(STATE_PATH, {})
    stats = state.setdefault("stats", {"lines": 0, "probes": 0, "cloudflare": 0, "since": time.time()})
    now = time.time()
    window = web["window"]
    sources = _sources(conf)
    state["sources"] = [f"{kind}: {name}" for kind, name in sources]
    offenders = set()
    for kind, name in sources:
        lines = _read_file(name, state) if kind == "file" else _read_container(name, state)
        for line in lines:
            req = parse_line(line)
            if not req:
                continue
            stats["lines"] += 1
            if web["ignore_hosts"] and req["host"] and _host_ignored(req["host"], web["ignore_hosts"]):
                continue
            label = classify(req)
            if not label:
                continue
            try:
                if any(ipaddress.ip_address(req["ip"]) in n for n in CLOUDFLARE):
                    stats["cloudflare"] += 1
                    continue
            except ValueError:
                continue
            if label == "probe":
                stats["probes"] += 1
            q = _hits[req["ip"]]
            q.append((now, label, req["path"][:120], req["host"]))
            offenders.add(req["ip"])
    # Expire old hits everywhere so memory stays bounded.
    for ip in list(_hits):
        q = _hits[ip]
        while q and now - q[0][0] > window:
            q.popleft()
        if not q:
            del _hits[ip]
    blocked_recently = state.setdefault("handled", {})
    for ip, ts in list(blocked_recently.items()):
        if now - ts > window:
            del blocked_recently[ip]
    nets = None
    for ip in offenders:
        q = _hits.get(ip)
        if not q or ip in blocked_recently:
            continue
        probes = [h for h in q if h[1] == "probe"]
        notfound = [h for h in q if h[1] == "404"]
        if len(probes) >= web["probe_hits"]:
            reason, sample = f"{len(probes)} probe requests", probes
        elif len(notfound) >= web["notfound_hits"]:
            reason, sample = f"{len(notfound)} not-found requests", notfound
        else:
            continue
        nets = nets if nets is not None else trusted_networks()
        prior = sum(1 for e in recent_events("webprobe", MAX_EVENTS)
                    if e.get("ip") == ip and e.get("action") == "blocked" and now - e.get("ts", 0) < 86400)
        seconds = web["repeat_block_seconds"] if prior >= 2 else web["block_seconds"]
        if web["mode"] == "block":
            action = _block(ip, seconds, reason, "webprobe", web, nets)
        else:
            why = is_protected(ip, nets)
            action = f"skipped ({why})" if why else "would block"
        blocked_recently[ip] = now
        paths = []
        for h in sample:
            if h[2] not in paths:
                paths.append(h[2])
        event = {"ts": now, "source": "webprobe", "ip": ip, "reason": reason, "action": action,
                 "seconds": seconds if action == "blocked" else 0, "paths": paths[:6],
                 "host": next((h[3] for h in sample if h[3]), "")}
        _record(event)
        if action == "blocked":
            _notify("Web probe blocked", f"{ip} blocked for {seconds // 60} min: {reason} "
                                         f"({', '.join(paths[:3])})")
    if own_state:
        _atomic_write(STATE_PATH, json.dumps(state))
    return state


def _notify(title, body):
    try:
        from csf_backend import notifications
        notifications.event("shield_block", title, body, "warning")
    except Exception:
        pass


# ---------------------------------------------------------------- tripwire

def _listening_ports():
    ports = {}
    for flag, proto in (("-Htln", "tcp"), ("-Huln", "udp")):
        rc, out = _run(["ss", flag], timeout=10)
        if rc != 0:
            continue
        for line in out.splitlines():
            cols = line.split()
            if len(cols) >= 4:
                m = re.search(r":(\d+)$", cols[3])
                if m:
                    ports.setdefault(int(m.group(1)), f"{proto} service listening")
    return ports


def tripwire_conflicts(ports):
    """{port: reason} for ports that must not become tripwires."""
    used = _listening_ports()
    for key in ("TCP_IN", "UDP_IN", "TCP6_IN", "UDP6_IN"):
        for p in _ports_from_csv(_csf_setting(key)):
            a, _, b = p.partition(":")
            for port in range(int(a), int(b or a) + 1):
                used.setdefault(port, f"open in {key}")
    try:
        from csf_backend import docker_manager
        for row in docker_manager.get_exposure_map().get("rows", []):
            if row.get("port"):
                used.setdefault(int(row["port"]), "published by " + row.get("container", "a container"))
    except Exception:
        pass
    for p in (22, 80, 443, 8080, 8750):
        used.setdefault(p, "needed for access")
    return {p: used[p] for p in ports if int(p) in used}


def check_tripwire(conf=None, state=None):
    """Report new tripwire catches (and share them with the fleet if enabled)."""
    global _known_trip
    conf = conf or load_config()
    if not conf["tripwire"]["enabled"] or not ipset_available():
        _known_trip = None
        return
    current = {r["ip"] for r in set_members(SET_TRIP)}
    if _known_trip is None:
        _known_trip = current
        return
    new = current - _known_trip
    _known_trip = current
    for ip in sorted(new)[:50]:
        secs = int(conf["tripwire"]["block_seconds"])
        _record({"ts": time.time(), "source": "tripwire", "ip": ip, "reason": "touched a tripwire port",
                 "action": "blocked", "seconds": secs, "paths": [], "host": ""})
        if conf["tripwire"]["share_fleet"]:
            threading.Thread(target=_fleet_push, args=(ip, secs, "tripwire"), daemon=True).start()
    if new:
        _notify("Tripwire caught scanners", f"{len(new)} IP(s) blocked: {', '.join(sorted(new)[:5])}"
                                            f"{' ...' if len(new) > 5 else ''}")


# ---------------------------------------------------------------- docker default-deny preview

def docker_preview(conf=None):
    """Which published container ports stay open / get closed under default-deny."""
    conf = conf or load_config()
    allowed = _ports_from_csv(_csf_setting("TCP_IN")) + [str(p) for p in conf["docker_deny"]["extra_ports"]]
    allowed_udp = _ports_from_csv(_csf_setting("UDP_IN"))

    def is_allowed(port, proto):
        for p in (allowed if proto == "tcp" else allowed_udp):
            a, _, b = p.partition(":")
            if int(a) <= port <= int(b or a):
                return True
        return False

    rows = []
    try:
        from csf_backend import docker_manager
        exposure = docker_manager.get_exposure_map().get("rows", [])
    except Exception:
        exposure = []
    seen = set()
    for r in exposure:
        if not r.get("port") or r.get("reach") == "localhost":
            continue
        key = (r["port"], r["proto"], r["container"])
        if key in seen:
            continue
        seen.add(key)
        rows.append({"container": r["container"], "port": r["port"], "proto": r["proto"],
                     "open": is_allowed(int(r["port"]), r["proto"])})
    rows.sort(key=lambda x: (x["open"], x["port"]))
    return {"rows": rows, "closing": sum(1 for r in rows if not r["open"]),
            "chain_ok": _chain_exists("iptables", "DOCKER-USER") if shutil.which("iptables") else False}


# ---------------------------------------------------------------- status / background tick

def _csfpost_has_block():
    try:
        with open(CSFPOST_PATH) as f:
            return BLOCK_BEGIN in f.read()
    except OSError:
        return False


def status():
    conf = load_config()
    state = _read_json(STATE_PATH, {})
    avail = ipset_available()
    return {
        "conf": conf,
        "ipset": avail,
        "sources": state.get("sources", []),
        "stats": state.get("stats", {}),
        "web_blocked": set_members(SET_WEB) if avail and conf["webprobe"]["mode"] == "block" else [],
        "trip_blocked": set_members(SET_TRIP) if avail and conf["tripwire"]["enabled"] else [],
        "events": recent_events(limit=150),
        "csfpost_active": _csfpost_has_block(),
    }


def reapply_if_changed():
    """After an update, refresh the managed csfpost block if this version renders it differently."""
    conf = load_config()
    block = build_block(conf)
    try:
        with open(CSFPOST_PATH) as f:
            content = f.read()
    except OSError:
        content = ""
    m = re.search(re.escape(BLOCK_BEGIN) + r".*?" + re.escape(BLOCK_END) + r"\n?", content, re.S)
    current = m.group(0) if m else ""
    if current != block:
        return apply(conf)
    return True, "unchanged"


def tick():
    """Called every ~30 s from the single notification watcher thread."""
    conf = load_config()
    state = _read_json(STATE_PATH, {})
    try:
        if conf["tripwire"]["enabled"] or conf["docker_deny"]["enabled"]:
            refresh_trusted_set()
        scan_webprobe(conf, state)
        check_tripwire(conf, state)
    finally:
        try:
            _atomic_write(STATE_PATH, json.dumps(state))
        except OSError:
            pass
