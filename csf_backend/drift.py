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
import re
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
        changes = _changes(base, cur)
        rows.append({**item, "path": WATCHED[name], "diff": diff[:800], "truncated": len(diff) > 800,
                     "added": added, "removed": removed, "digest": _digest(cur),
                     "changes": changes[:MAX_CHANGES], "too_many": len(changes) > MAX_CHANGES,
                     "settings": [c for c in changes[:MAX_CHANGES] if c["kind"] != "comment"],
                     "comments": [c for c in changes[:MAX_CHANGES] if c["kind"] == "comment"]})
    return rows


MAX_CHANGES = 400
_SETTING_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*"?(.*?)"?\s*$')


def _settings_in(lines):
    out = {}
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        m = _SETTING_RE.match(s)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _entries_in(lines):
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def _opcodes(base, cur):
    a, b = base.splitlines(True), cur.splitlines(True)
    ops = []
    for op in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op[0] != "equal":
            ops += _split_block(a, b, *op)
    return a, b, ops


def _runs(lines, start, end):
    """[(is_comment, from, to)] runs of comment/blank lines vs. other lines."""
    out = []
    for k in range(start, end):
        c = not lines[k].strip() or lines[k].lstrip().startswith("#")
        if out and out[-1][0] == c:
            out[-1][2] = k + 1
        else:
            out.append([c, k, k + 1])
    return out


def _split_block(a, b, tag, i1, i2, j1, j2):
    """Split a replaced block into comment and setting parts when both sides line up, so a
    comment edit next to a setting edit can be decided on its own."""
    if tag != "replace":
        return [(tag, i1, i2, j1, j2)]
    ra, rb = _runs(a, i1, i2), _runs(b, j1, j2)
    if len(ra) < 2 or [r[0] for r in ra] != [r[0] for r in rb]:
        return [(tag, i1, i2, j1, j2)]
    return [("replace", x[1], x[2], y[1], y[2]) for x, y in zip(ra, rb) if a[x[1]:x[2]] != b[y[1]:y[2]]]


def _changes(base, cur):
    """Each changed block as one reviewable change, with a plain-English summary."""
    from csf_backend import setting_help
    a, b, ops = _opcodes(base, cur)
    out = []
    for i, (_tag, i1, i2, j1, j2) in enumerate(ops):
        old = [ln.rstrip("\r\n") for ln in a[i1:i2]]
        new = [ln.rstrip("\r\n") for ln in b[j1:j2]]
        so, sn = _settings_in(old), _settings_in(new)
        items = []
        for k in sn:
            if k in so and so[k] != sn[k]:
                items.append({"type": "changed", "key": k, "old": so[k], "new": sn[k]})
            elif k not in so:
                items.append({"type": "added", "key": k, "new": sn[k]})
        items += [{"type": "removed", "key": k, "old": so[k]} for k in so if k not in sn]
        if not so and not sn:   # list files (csf.allow, csf.ignore…) and scripts: one line per entry
            eo, en = _entries_in(old), _entries_in(new)
            items += [{"type": "added", "line": e} for e in en if e not in eo]
            items += [{"type": "removed", "line": e} for e in eo if e not in en]
        for it in items:
            h = setting_help.get_help(it.get("key", "")) if it.get("key") else None
            if h:
                it["help"] = h.get("plain", "")
        out.append({"id": i, "line": j1 + 1, "old": old, "new": new,
                    "kind": "comment" if not items else "setting", "items": items})
    return out


def apply_choices(name, digest, choices, edits):
    """Rebuild the file from the reviewed changes. choices: {id: 'keep'|'undo'|'edit'},
    edits: {id: text}. Unlisted changes are kept. Returns (ok, message, file_changed)."""
    if name not in WATCHED:
        return False, "Unknown file", False
    path = WATCHED[name]
    with _lock:
        base = _baseline(name)
        cur = _read(path)
        if base is None or cur is None:
            return False, "No saved copy of that file", False
        if _digest(cur) != digest:
            return False, f"{name} changed again while you were reviewing it. Review the latest version.", False
        a, b, ops = _opcodes(base, cur)
        nl = "\r\n" if "\r\n" in cur else "\n"
        parts, pos = [], 0
        for i, (_tag, i1, i2, j1, j2) in enumerate(ops):
            parts += a[pos:i1]
            pick = choices.get(i, "keep")
            if pick == "undo":
                parts += a[i1:i2]
            elif pick == "edit":
                text = (edits.get(i) or "").replace("\r\n", "\n").replace("\r", "\n")
                lines = text.split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                parts += [ln + nl for ln in lines]
            else:
                parts += b[j1:j2]
            pos = i2
        parts += a[pos:]
        merged = "".join(parts)
        changed = merged != cur
        if changed:
            try:
                mode = os.stat(path).st_mode & 0o777
            except OSError:
                mode = 0o700 if name.endswith(".sh") else 0o600
            _atomic_write(path, merged, mode)
        _atomic_write(_baseline_path(name), merged)
        state = _load_state()
        state.get("pending", {}).pop(name, None)
        _save_state(state)
    kept = sum(1 for i in range(len(ops)) if choices.get(i, "keep") == "keep")
    undone = sum(1 for v in choices.values() if v == "undo")
    edited = sum(1 for v in choices.values() if v == "edit")
    bits = [f"{n} {w}" for n, w in ((kept, "kept"), (undone, "undone"), (edited, "edited")) if n]
    return True, f"{name}: " + ", ".join(bits or ["no changes"]), changed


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
