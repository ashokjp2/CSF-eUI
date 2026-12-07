"""Detect firewall config files changed outside CSF-eUI (shell edits, scripts, other tools).

A baseline copy of each watched file is kept. Successful changes made through the UI or
API refresh the baseline (app.py after_request), as do CSF-eUI's own background writers.
The watcher compares files with their baseline every ~30 s; a difference becomes a
pending drift that the UI shows as a banner with a diff, to accept or restore.
"""
import difflib
import hashlib
import json
import os
import tempfile
import threading
import time

WATCHED = {
    "csf.conf": "/etc/csf/csf.conf",
    "csf.allow": "/etc/csf/csf.allow",
    "csf.ignore": "/etc/csf/csf.ignore",
    "csf.pignore": "/etc/csf/csf.pignore",
    "csf.blocklists": "/etc/csf/csf.blocklists",
    "csf.redirect": "/etc/csf/csf.redirect",
    "csfpre.sh": "/etc/csf/csfpre.sh",
    "csfpost.sh": "/etc/csf/csfpost.sh",
}
# csf.deny is left out on purpose: LFD appends to it on every permanent block.
BASE_DIR = "/var/lib/csfv2/drift"
STATE_PATH = "/var/lib/csfv2/drift/state.json"
MAX_BYTES = 2 * 1024 * 1024
_lock = threading.RLock()


def _read(path):
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
        return None if len(data) > MAX_BYTES else data.decode("utf-8", "replace")
    except FileNotFoundError:
        return ""
    except OSError:
        return None


def _digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _atomic_write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".drift-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _load_state():
    try:
        with open(STATE_PATH) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state):
    _atomic_write(STATE_PATH, json.dumps(state))


def _baseline_path(name):
    return os.path.join(BASE_DIR, name + ".base")


def _baseline(name):
    try:
        with open(_baseline_path(name), encoding="utf-8", newline="") as f:
            return f.read()
    except OSError:
        return None


def refresh_baseline(names=None):
    """Take the current content as known-good. Files with a pending drift are left alone so
    an outside edit isn't silently absorbed by an unrelated UI change."""
    with _lock:
        state = _load_state()
        pending = state.get("pending", {})
        for name, path in WATCHED.items():
            if names and name not in names:
                continue
            if name in pending:
                continue
            text = _read(path)
            if text is None:
                continue
            if _baseline(name) != text:
                _atomic_write(_baseline_path(name), text)


def check():
    """Compare files with their baseline; record new drifts. Returns names that newly drifted."""
    new = []
    with _lock:
        state = _load_state()
        pending = state.setdefault("pending", {})
        for name, path in WATCHED.items():
            text = _read(path)
            if text is None:
                continue
            base = _baseline(name)
            if base is None:
                _atomic_write(_baseline_path(name), text)
                continue
            if text == base:
                pending.pop(name, None)
                continue
            digest = _digest(text)
            entry = pending.get(name)
            if entry and entry.get("digest") == digest:
                continue
            pending[name] = {"detected": time.time(), "digest": digest,
                             "first_detected": (entry or {}).get("first_detected", time.time())}
            new.append(name)
        _save_state(state)
    if new:
        try:
            from csf_backend import notifications
            notifications.event("config_drift", "Firewall config changed outside CSF-eUI",
                                "Changed: " + ", ".join(new) + ". Review it on the Changes outside the UI page.",
                                "warning")
        except Exception:
            pass
    return new


def pending():
    """[{name, detected}] for the banner (cheap: reads one small JSON file)."""
    state = _load_state()
    return [{"name": n, "detected": e.get("first_detected") or e.get("detected")}
            for n, e in sorted(state.get("pending", {}).items()) if n in WATCHED]


def details():
    rows = []
    for item in pending():
        name = item["name"]
        base = _baseline(name) or ""
        cur = _read(WATCHED[name])
        cur = "" if cur is None else cur
        diff = list(difflib.unified_diff(base.splitlines(), cur.splitlines(), "known to CSF-eUI", "on disk now",
                                         lineterm="", n=2))
        added = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
        removed = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
        rows.append({**item, "path": WATCHED[name], "diff": diff[:800], "truncated": len(diff) > 800,
                     "added": added, "removed": removed})
    return rows


def accept(name):
    if name not in WATCHED:
        return False
    with _lock:
        state = _load_state()
        state.get("pending", {}).pop(name, None)
        _save_state(state)
        text = _read(WATCHED[name])
        if text is not None:
            _atomic_write(_baseline_path(name), text)
    return True


def restore(name):
    """Put the baseline content back. The caller restarts the firewall."""
    if name not in WATCHED:
        return False, "Unknown file"
    base = _baseline(name)
    if base is None:
        return False, "No saved copy of that file"
    path = WATCHED[name]
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o700 if name.endswith(".sh") else 0o600
    with _lock:
        _atomic_write(path, base, mode)
        state = _load_state()
        state.get("pending", {}).pop(name, None)
        _save_state(state)
    return True, f"Restored {name}"
