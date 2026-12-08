"""Ping tool: ping any host / IP / device with live results.

- Uses the laptop's own `ping` command (Windows, Mac, Linux). No shell is used and the host is strictly validated.
- If the `ping` command is missing (or ICMP is blocked), it falls back to a TCP connect (port 443/80), and the result says so.
- Each job runs separately; the UI polls the status repeatedly. Old jobs are cleaned up automatically.
"""
import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
import uuid

MAX_COUNT = 20
MAX_JOBS = 8
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
TIME_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)

JOBS = {}
_lock = threading.Lock()


def clean_host(h):
    """Returns a valid host (domain or IP), otherwise raises. Anything starting with '-' is never run."""
    h = (h or "").strip()
    h = re.sub(r"^[a-z]+://", "", h, flags=re.I).split("/")[0].strip()
    if not h:
        raise ValueError("Enter a host or IP (e.g. 8.8.8.8 or google.com)")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    if h.startswith("-") or not HOST_RE.match(h):
        raise ValueError("Invalid host name. Enter only a domain (google.com) or an IP (192.168.1.1).")
    return h


def _cmd(host, count, timeout_s):
    sysname = platform.system()
    if sysname == "Windows":
        return ["ping", "-n", str(count), "-w", str(int(timeout_s * 1000)), host]
    if sysname == "Darwin":
        return ["ping", "-c", str(count), "-W", str(int(timeout_s * 1000)), host]
    return ["ping", "-c", str(count), "-W", str(int(timeout_s)), host]


def _finish(job):
    t = job["times"]
    sent = job["sent_target"] if job["state"] != "cancelled" else max(len(t), job.get("seen", 0))
    job["sent"] = max(sent, len(t))
    job["received"] = len(t)
    job["loss"] = round(100 * (job["sent"] - len(t)) / job["sent"], 1) if job["sent"] else 100.0
    if t:
        job["min"], job["max"], job["avg"] = round(min(t), 1), round(max(t), 1), round(sum(t) / len(t), 1)
        job["jitter"] = round(sum(abs(t[i] - t[i - 1]) for i in range(1, len(t))) / (len(t) - 1), 1) if len(t) > 1 else 0.0
    if job["state"] == "running":
        job["state"] = "done"
    job["ended"] = time.time()


def _run_icmp(job):
    p = subprocess.Popen(_cmd(job["host"], job["count"], 2), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors="ignore")
    job["proc"] = p
    for line in p.stdout:
        if job["state"] == "cancelled":
            break
        low = line.lower()
        m = TIME_RE.search(line)
        if m and ("ttl" in low or "icmp_seq" in low or "bytes from" in low or "reply" in low):
            job["times"].append(float(m.group(1).replace(",", ".")))
            sq = re.search(r"icmp_seq=(\d+)", line)
            n = int(sq.group(1)) if sq else job.get("seen", 0) + 1
            for k in range(job.get("seen", 0) + 1, n):          # Linux/Mac print nothing for a lost packet
                job["rows"].append({"n": k, "ms": None})
            job["seen"] = max(n, job.get("seen", 0) + 1) if not sq else n
            job["rows"].append({"n": job["seen"], "ms": job["times"][-1]})
        elif any(k in low for k in ("timed out", "unreachable", "100% packet loss", "no answer", "failure")) and "ttl" not in low:
            job["seen"] = job.get("seen", 0) + 1
            if "unknown host" in low or "could not find host" in low or "name or service" in low or "failure in name" in low:
                job["error"] = "Host name not found (DNS). Check the spelling or your internet."
            else:
                job["rows"].append({"n": job["seen"], "ms": None})
        elif "unknown host" in low or "could not find host" in low or "name or service not known" in low or "temporary failure" in low:
            job["error"] = "Host name not found (DNS). Check the spelling or your internet."
    try:
        p.wait(timeout=3)
    except Exception:
        p.kill()


def _run_tcp(job):
    job["mode"] = "tcp"
    host = job["host"]
    for i in range(job["count"]):
        if job["state"] == "cancelled":
            break
        ms = None
        for port in (443, 80):
            s0 = time.time()
            try:
                socket.create_connection((host, port), 2).close()
                ms = (time.time() - s0) * 1000
                break
            except socket.gaierror:
                job["error"] = "Host name not found (DNS). Check the spelling or your internet."
                return
            except Exception:
                continue
        job["seen"] = i + 1
        if ms is not None:
            job["times"].append(ms)
        job["rows"].append({"n": i + 1, "ms": round(ms, 1) if ms is not None else None})
        time.sleep(0.5)


def _worker(job):
    try:
        try:
            _run_icmp(job)
        except (FileNotFoundError, PermissionError):
            job["note"] = "The `ping` command was not found on the laptop, so TCP (port 443/80) was used. The result may differ slightly from an ICMP ping."
            _run_tcp(job)
        if job["mode"] == "icmp" and not job["times"] and not job["error"] and job["state"] == "running":
            job["note"] = "No ping response. The device/host may block ping (many devices do), or it may be off."
    except Exception as e:
        job["error"] = f"Problem running ping: {e}"
    finally:
        _finish(job)


def start(host, count=6, by=""):
    host = clean_host(host)
    count = max(1, min(int(count or 6), MAX_COUNT))
    now = time.time()
    with _lock:
        for k in [k for k, j in JOBS.items() if j.get("ended") and now - j["ended"] > 600]:
            JOBS.pop(k, None)
        if sum(1 for j in JOBS.values() if j["state"] == "running") >= MAX_JOBS:
            raise RuntimeError("Too many pings are running at once, wait a moment and try again.")
        jid = uuid.uuid4().hex[:10]
        job = {"id": jid, "host": host, "count": count, "sent_target": count, "state": "running", "mode": "icmp",
               "times": [], "rows": [], "error": None, "note": None, "by": by, "started": now}
        JOBS[jid] = job
    threading.Thread(target=_worker, args=(job,), daemon=True).start()
    return jid


def cancel(jid):
    j = JOBS.get(jid)
    if j and j["state"] == "running":
        j["state"] = "cancelled"
        p = j.get("proc")
        if p:
            try:
                p.kill()
            except Exception:
                pass
    return bool(j)


def status(jid):
    j = JOBS.get(jid)
    if not j:
        return None
    out = {k: v for k, v in j.items() if k not in ("proc", "times")}
    out["times"] = list(j["times"])
    if j["state"] == "running" and j["times"]:      # so numbers show while still running
        t = j["times"]
        out.update(received=len(t), sent=j.get("seen", len(t)), min=round(min(t), 1), max=round(max(t), 1),
                   avg=round(sum(t) / len(t), 1))
    return out
