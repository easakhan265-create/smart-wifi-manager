"""Traces: everything exchanged with the router (every HTTP call, error, connect/disconnect) is recorded here.

- Only calls to the router's IP are recorded (not internet calls).
- Passwords / bodies are never recorded. Only: when, which URL, status, how long it took, error.
- The last 500 entries are kept in memory and in data/traces.jsonl (older ones are dropped once it exceeds 1 MB).
"""
import collections
import json
import os
import threading
import time
from urllib.parse import urlparse

import requests

_lock = threading.Lock()
BUF = collections.deque(maxlen=500)
_seq = 0
_file = None
_hosts = set()
_patched = False


def init(path):
    global _file, _seq
    _file = path
    if os.path.exists(path):
        try:
            for line in open(path, encoding="utf-8").read().splitlines()[-500:]:
                e = json.loads(line)
                BUF.append(e)
                _seq = max(_seq, e["id"])
        except Exception:
            pass
    _patch()


def watch(host):
    if host:
        _hosts.add(host.split(":")[0])


def _write(e):
    if not _file:
        return
    try:
        if os.path.exists(_file) and os.path.getsize(_file) > 1_000_000:
            keep = open(_file, encoding="utf-8").read().splitlines()[-300:]
            open(_file, "w", encoding="utf-8").write("\n".join(keep) + "\n")
        with open(_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    except Exception:
        pass


def add(kind, msg, **extra):
    """kind: http | event | error | action"""
    global _seq
    with _lock:
        _seq += 1
        e = {"id": _seq, "t": int(time.time() * 1000), "kind": kind, "msg": str(msg)[:400]}
        e.update({k: v for k, v in extra.items() if v is not None})
        BUF.append(e)
        _write(e)
        return e


def event(msg, **kw):
    return add("event", msg, **kw)


def error(msg, **kw):
    return add("error", msg, **kw)


def get(since=0, kind=None, limit=300):
    with _lock:
        rows = [e for e in BUF if e["id"] > since and (not kind or kind == "all" or e["kind"] == kind)]
    return rows[-limit:]


def clear():
    with _lock:
        BUF.clear()
        if _file and os.path.exists(_file):
            open(_file, "w").close()


def _patch():
    """Record every requests call that goes to the router IP."""
    global _patched
    if _patched:
        return
    _patched = True
    orig = requests.Session.request

    def wrapped(self, method, url, *a, **k):
        host = urlparse(str(url)).hostname
        if host not in _hosts:
            return orig(self, method, url, *a, **k)
        t0 = time.time()
        path = urlparse(str(url)).path or "/"
        try:
            r = orig(self, method, url, *a, **k)
            ms = int((time.time() - t0) * 1000)
            snippet, stream = None, bool(k.get("stream"))      # do not read the body of a streamed call (it would download everything)
            if r.status_code >= 400 and not stream:
                snippet = " ".join(r.text.split())[:160]
            add("http" if r.status_code < 400 else "error", f"{method.upper()} {path}",
                status=r.status_code, ms=ms, size=None if stream else len(r.content), host=host, detail=snippet)
            return r
        except Exception as ex:
            add("error", f"{method.upper()} {path}", status=0, ms=int((time.time() - t0) * 1000),
                host=host, detail=f"{type(ex).__name__}: {str(ex)[:160]}")
            raise

    requests.Session.request = wrapped
