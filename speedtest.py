"""Internet speed test run from the laptop (multi-connection).

A browser test (HTTP/2) usually runs all downloads over ONE connection, so it reports less than the real line speed.
This test runs on the laptop, opens several separate TCP connections, and first tries several servers
in order to pick the fastest. Warm-up time is not counted in the result.

The result is in Mbps (megabits/sec). It does no harm to the router: only internet traffic is generated.
"""
import os
import socket
import threading
import time

import requests

SERVERS = [
    {"company": "Cloudflare, Inc.", "where": "", "id": "cloudflare", "name": "Cloudflare", "down": "https://speed.cloudflare.com/__down?bytes=100000000",
     "up": "https://speed.cloudflare.com/__up", "ping": "speed.cloudflare.com:443"},
    {"company": "OVHcloud", "where": "Europe (France)", "id": "ovh", "name": "OVH (Europe)", "down": "https://proof.ovh.net/files/100Mb.dat", "up": None,
     "ping": "proof.ovh.net:443"},
    {"company": "Tele2 AB", "where": "Europe (Sweden)", "id": "tele2", "name": "Tele2 (Europe)", "down": "http://speedtest.tele2.net/100MB.zip", "up": None,
     "ping": "speedtest.tele2.net:80"},
    {"company": "Hetzner Online GmbH", "where": "Europe (Germany)", "id": "hetzner", "name": "Hetzner (Germany)", "down": "https://speed.hetzner.de/100MB.bin", "up": None,
     "ping": "speed.hetzner.de:443"},
    {"company": "ThinkBroadband", "where": "Europe (UK)", "id": "thinkbb", "name": "ThinkBroadband (UK)", "down": "http://ipv4.download.thinkbroadband.com/100MB.zip",
     "up": None, "ping": "ipv4.download.thinkbroadband.com:80"},
    # Servers close to Asia (faster from Pakistan than Europe): any that cannot be opened drop out with 0
    {"company": "Linode (Akamai)", "where": "Asia (Mumbai, India)", "id": "linode-mum", "name": "Linode (Mumbai)", "down": "http://speedtest.mumbai1.linode.com/100MB-mumbai.bin",
     "up": None, "ping": "speedtest.mumbai1.linode.com:80"},
    {"company": "Linode (Akamai)", "where": "Asia (Singapore)", "id": "linode-sgp", "name": "Linode (Singapore)", "down": "http://speedtest.singapore.linode.com/100MB-singapore.bin",
     "up": None, "ping": "speedtest.singapore.linode.com:80"},
    {"company": "DigitalOcean, LLC", "where": "Asia (Bangalore, India)", "id": "do-blr", "name": "DigitalOcean (Bangalore)", "down": "http://speedtest-blr1.digitalocean.com/100mb.test",
     "up": None, "ping": "speedtest-blr1.digitalocean.com:80"},
    {"company": "Vultr (Constant)", "where": "Asia (Singapore)", "id": "vultr-sgp", "name": "Vultr (Singapore)",
     "down": "https://sgp-ping.vultr.com/vultr.com.100MB.bin", "up": None, "ping": "sgp-ping.vultr.com:443"},
    {"company": "DigitalOcean, LLC", "where": "Asia (Singapore)", "id": "do-sgp", "name": "DigitalOcean (Singapore)", "down": "http://speedtest-sgp1.digitalocean.com/100mb.test",
     "up": None, "ping": "speedtest-sgp1.digitalocean.com:80"},
]
UA = {"User-Agent": "Mozilla/5.0 router-panel-speedtest"}
THREADS = 8
WARM, DOWN_S, UP_S, PICK_S = 2.0, 8.0, 6.0, 3.0


class Cancelled(Exception):
    pass


class Meter:
    """Thread-safe byte counter + sampler. speed = bytes after warm-up only / time."""

    def __init__(self, seconds, warm, on_live, cancel):
        self.n = [0] * 64
        self.seconds, self.warm, self.on_live, self.cancel = seconds, warm, on_live, cancel
        self.stop = threading.Event()
        self.err = None                      # last reason the connection failed (shown to the user)

    def fail(self, e):
        if isinstance(e, requests.exceptions.SSLError):
            self.err = "SSL/certificate problem"
        elif isinstance(e, requests.exceptions.ConnectTimeout):
            self.err = "could not connect (timeout)"
        elif isinstance(e, requests.exceptions.ReadTimeout):
            self.err = "no data received (timeout)"
        elif isinstance(e, requests.exceptions.ConnectionError):
            m = str(e).lower()
            self.err = "DNS not found (site blocked or no internet)" if ("name or service" in m or "getaddrinfo" in m or "resolve" in m) else "connection dropped / blocked"
        else:
            self.err = type(e).__name__

    def add(self, slot, k):
        self.n[slot] += k

    def total(self):
        return sum(self.n)

    def run(self, workers):
        """workers: list of callables f(slot, meter). Runs them and returns Mbps."""
        ths = [threading.Thread(target=w, args=(i, self), daemon=True) for i, w in enumerate(workers)]
        t0 = time.time()
        for t in ths:
            t.start()
        base = None
        last_b, last_t = 0, t0
        while True:
            time.sleep(0.25)
            now, b = time.time(), self.total()
            if self.cancel.is_set():
                self.stop.set()
                raise Cancelled()
            el = now - t0
            if el > 1.0 and not any(t.is_alive() for t in ths):      # all connections failed: do not wait the full time
                break
            if base is None and el >= self.warm:
                base = (b, now)
            if self.on_live:
                self.on_live((b - last_b) * 8 / max(now - last_t, 1e-6) / 1e6, min(el / self.seconds, 1))
            last_b, last_t = b, now
            if el >= self.seconds:
                break
        end_b, end_t = self.total(), time.time()
        self.stop.set()
        for t in ths:
            t.join(timeout=2)
        if base is None or end_t - base[1] < 0.5:
            return 0.0
        return (end_b - base[0]) * 8 / (end_t - base[1]) / 1e6


def _down_worker(url):
    def w(slot, m):
        s = requests.Session()
        while not m.stop.is_set():
            try:
                with s.get(url, stream=True, timeout=(5, 8), headers=UA) as r:
                    if r.status_code != 200:
                        m.err = f"server ne HTTP {r.status_code} diya"
                        return
                    for chunk in r.iter_content(65536):
                        if m.stop.is_set():
                            return
                        m.add(slot, len(chunk))
            except Exception as e:
                if m.stop.is_set():
                    return
                m.fail(e)
                time.sleep(0.3)
    return w


def _up_worker(url):
    block = os.urandom(262144)

    def gen(slot, m):
        for _ in range(100):               # ~25 MB har request
            if m.stop.is_set():
                return
            m.add(slot, len(block))
            yield block

    def w(slot, m):
        s = requests.Session()
        while not m.stop.is_set():
            try:
                s.post(url, data=gen(slot, m), timeout=(5, 8), headers=UA)
            except Exception as e:
                if m.stop.is_set():
                    return
                m.fail(e)
                time.sleep(0.3)
    return w


def tcp_ping(hostport, n=8):
    host, port = hostport.rsplit(":", 1)
    t = []
    for _ in range(n):
        s0 = time.time()
        try:
            socket.create_connection((host, int(port)), 3).close()
            t.append((time.time() - s0) * 1000)
        except Exception:
            pass
    if len(t) < 2:
        return None, None
    t = t[1:]
    jit = sum(abs(t[i] - t[i - 1]) for i in range(1, len(t))) / max(len(t) - 1, 1)
    return min(t), jit

COLOS = {"KHI": "Karachi", "LHE": "Lahore", "ISB": "Islamabad", "DXB": "Dubai", "FJR": "Fujairah", "DOH": "Doha", "MCT": "Muscat",
         "BAH": "Bahrain", "KWI": "Kuwait", "JED": "Jeddah", "RUH": "Riyadh", "BOM": "Mumbai", "DEL": "Delhi", "MAA": "Chennai",
         "BLR": "Bangalore", "HYD": "Hyderabad", "SIN": "Singapore", "HKG": "Hong Kong", "FRA": "Frankfurt", "LHR": "London",
         "AMS": "Amsterdam", "CDG": "Paris", "MRS": "Marseille", "MXP": "Milan", "IST": "Istanbul"}
_ME = {"t": 0, "v": None}


def load_servers(path):
    """Built-in servers + data/servers.json (your own servers). Each entry: id, name, company, where, down, up(optional), ping(host:port)."""
    out = list(SERVERS)
    try:
        import json
        for sv in json.load(open(path)):
            if all(sv.get(k) for k in ("id", "name", "down")) and str(sv["down"]).startswith(("http://", "https://")):
                host = str(sv["down"]).split("/")[2]
                sv = {"company": "", "where": "", "up": None, "ping": host + (":443" if sv["down"].startswith("https") else ":80"), **sv}
                out = [x for x in out if x["id"] != sv["id"]] + [sv]
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return out


def my_connection():
    """Your own connection: public IP, ISP, city (from geo-IP). Cached for 10 minutes."""
    if _ME["v"] and time.time() - _ME["t"] < 600:
        return _ME["v"]
    v = {"ip": None, "isp": None, "city": None, "region": None, "country": None}
    try:
        r = requests.get("http://ip-api.com/json/?fields=status,query,isp,org,city,regionName,country", timeout=5, headers=UA).json()
        if r.get("status") == "success":
            v = {"ip": r.get("query"), "isp": r.get("isp") or r.get("org"), "city": r.get("city"), "region": r.get("regionName"), "country": r.get("country")}
    except Exception:
        pass
    if v["ip"] or not _ME["v"]:
        _ME.update(t=time.time(), v=v)
    return _ME["v"]


def server_info(sv):
    """Which server and which company: name, company, host, IP (from DNS), location. Also the data-center code for Cloudflare."""
    host = sv["ping"].rsplit(":", 1)[0]
    info = {"name": sv["name"], "company": sv.get("company", ""), "where": sv.get("where", ""), "host": host, "ip": None, "colo": None}
    try:
        info["ip"] = socket.gethostbyname(host)
    except Exception:
        pass
    if sv["id"] == "cloudflare":
        try:
            r = requests.get("https://speed.cloudflare.com/cdn-cgi/trace", timeout=4, headers=UA)
            for line in r.text.splitlines():
                if line.startswith("colo="):
                    info["colo"] = line[5:].strip()[:8]
            if info["colo"]:
                info["colo"] = f'{COLOS.get(info["colo"], "")} ({info["colo"]})'.strip() if info["colo"] in COLOS else info["colo"]
                info["where"] = info["colo"].split(" (")[0] + " data center" if "(" in info["colo"] else ""
        except Exception:
            pass
    return info


def run(status, cancel, servers=None, threads=THREADS, down_s=DOWN_S, up_s=UP_S, pick_s=PICK_S):
    """status: dict shown in the UI (phase, live, progress, candidates, result, error)."""
    servers = servers or SERVERS
    try:
        # 1) try all servers briefly (in parallel). The reason is recorded for any that do not open.
        status.update(phase="pick", live=0, progress=0, candidates=[], error=None, server=None, server_info=None, me=my_connection(), dl=None)
        cands, errs = {}, {}

        def probe(sv):
            try:
                m = Meter(pick_s, 0.7, None, cancel)
                v = m.run([_down_worker(sv["down"])] * 3)
                cands[sv["id"]] = round(v, 1)
                if v <= 0:
                    errs[sv["id"]] = m.err or "no data received"
            except Cancelled:
                pass
            except Exception as e:
                cands[sv["id"]] = 0.0
                errs[sv["id"]] = type(e).__name__
        ths = [threading.Thread(target=probe, args=(sv,), daemon=True) for sv in servers]
        [t.start() for t in ths]
        [t.join() for t in ths]
        if cancel.is_set():
            raise Cancelled()
        status["candidates"] = [{"id": s["id"], "name": s["name"], "mbps": cands.get(s["id"], 0.0),
                                 "company": s.get("company", ""), "err": errs.get(s["id"])} for s in servers]
        ranked = sorted((s for s in servers if cands.get(s["id"], 0.0) > 0), key=lambda s: -cands[s["id"]])
        if not ranked:
            why = "; ".join(f"{s['name']}: {errs.get(s['id'], '?')}" for s in servers[:4])
            raise Exception("No speed server could be opened. Check the laptop's internet / VPN / firewall. (" + why + ")")

        # 2) download: fastest server; if it returns 0, try the next (a server sometimes cuts off after being picked)
        best, dl = None, 0.0
        for sv in ranked[:3]:
            best = sv
            status.update(phase="ping", progress=0, server=sv["name"], server_info=server_info(sv))
            ping, jit = tcp_ping(sv["ping"])
            status.update(phase="down", live=0, progress=0)
            dl = Meter(down_s, WARM, lambda v, f: status.update(live=round(v, 1), progress=f), cancel) \
                .run([_down_worker(sv["down"])] * threads)
            if dl > 0:
                break
        if dl <= 0:
            raise Exception("Download started but no data arrived. Try again or turn off the VPN.")
        status["dl"] = round(dl, 2)

        # 3) upload (only Cloudflare has an upload endpoint)
        ul = None
        upsv = best if best.get("up") else next((s for s in servers if s.get("up")), None)
        if upsv and cands.get(upsv["id"], 0.0) > 0:
            status.update(phase="up", live=0, progress=0)
            ul = Meter(up_s, WARM, lambda v, f: status.update(live=round(v, 1), progress=f), cancel) \
                .run([_up_worker(upsv["up"])] * max(threads // 2, 2))
        res = {"t": int(time.time() * 1000), "kind": "laptop", "server": best["name"], "server_info": status.get("server_info"), "threads": threads,
               "ping": round(ping, 1) if ping is not None else None,
               "jitter": round(jit, 1) if jit is not None else None,
               "dl": round(dl, 2), "ul": round(ul, 2) if ul is not None else None}
        status.update(phase="done", live=0, progress=1, result=res)
        return res
    except Cancelled:
        status.update(phase="cancelled", live=0)
    except Exception as e:
        status.update(phase="error", live=0, error=str(e))
    return None
