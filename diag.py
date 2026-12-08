"""Router Diagnostics: READ-ONLY, changes nothing on the router.

Produces one report with the router status, the result of every driver function and (for Huawei GPON)
samples of a few router pages. The report shows what works and what does not,
so an incorrect or incomplete driver can be fixed accordingly.
Passwords and WiFi keys are masked in the report.
"""
import platform
import re
import socket
import sys
import time

import requests

PUBLIC_PATHS = ["/", "/api/webserver/SesTokInfo", "/api/device/basic_information", "/asp/GetRandCount.asp",
                "/html/home.html", "/login.html", "/index.asp"]
# Huawei GPON pages (read-only, after login)
GPON_PAGES = ["/html/bbsp/common/GetLanUserDevInfo.asp", "/html/bbsp/macfilter/macfilter.asp",
              "/html/ssmp/deviceinfo/deviceinfo.asp", "/html/bbsp/common/wan_list.asp",
              "/html/ssmp/devmanage/devmanage.asp", "/html/amp/wlanbasic/wlan_list.asp"]
_SECRET = re.compile(r'(?i)((?:psk|passphrase|password|pwd|wpakey|presharedkey|secret|token|sid)[^"\',;:=]{0,40}["\']?\s*[:=,]\s*["\'])([^"\']{1,})')


def redact(s):
    return _SECRET.sub(lambda m: m.group(1) + "****", s)


def mask_mac(m):
    p = (m or "").split(":")
    return ":".join(p[:3] + ["xx"] * (len(p) - 3)) if len(p) == 6 else m


def _snip(text, n=700):
    return redact(" ".join(text.split()))[:n]


def _step(lines, title, fn):
    t0 = time.time()
    try:
        res = fn()
        lines.append(f"[OK]   {title}  ({int((time.time() - t0) * 1000)} ms)  {res if res is not None else ''}")
    except Exception as e:
        lines.append(f"[FAIL] {title}  ({int((time.time() - t0) * 1000)} ms)  {type(e).__name__}: {str(e)[:220]}")


def _gpon_session(driver):
    """The requests.Session of AutoDriver -> HuaweiDriver -> HuaweiGponDriver (if any)."""
    d = driver
    for _ in range(3):
        if d is None:
            return None, None
        if getattr(d, "family", "") == "GPON":
            return d.s, d.base
        d = getattr(d, "inner", None)
    return None, None


def _hints(raw, path):
    """Text around the important keywords (no need to send the whole page)."""
    pat = r"(?i)up\s*_?time|run\s*_?time|running" if "deviceinfo" in path else \
          r"enableFilter|\bMode\b|MacFilter|hwonttoken|MacFilterRight|MacFilterPolicy" if "macfilter" in path else None
    if not pat:
        return ""
    flat = " ".join(raw.split())
    out = []
    for m in re.finditer(pat, flat):
        a, b = max(0, m.start() - 60), min(len(flat), m.end() + 110)
        seg = redact(flat[a:b])
        if not any(seg[:40] in o for o in out):
            out.append("..." + seg + "...")
        if len(out) >= 8:
            break
    return " | ".join(out)


def run(ip, conf=None, driver=None):
    L = []
    L.append("=== ROUTER PANEL DIAGNOSTICS ===")
    L.append(f"Waqt: {time.strftime('%Y-%m-%d %H:%M:%S')}   Python {sys.version.split()[0]}   {platform.platform()}")
    L.append(f"Router IP: {ip}   Driver (selected): {(conf or {}).get('driver', '-')}")
    L.append("")
    L.append("--- 1) Reaching the router ---")
    _step(L, f"ping/TCP {ip}:80", lambda: socket.create_connection((ip, 80), 4).close())
    base = f"http://{ip}"
    L.append("")
    L.append("--- 2) Public pages (bina login) ---")
    for p in PUBLIC_PATHS:
        try:
            r = requests.get(base + p, timeout=6, allow_redirects=False)
            L.append(f"GET {p}  -> {r.status_code}  server={r.headers.get('Server', '-')}  "
                     f"type={r.headers.get('Content-Type', '-')}  len={len(r.content)}")
            if r.status_code < 400:
                L.append("     " + _snip(r.text, 260))
        except Exception as e:
            L.append(f"GET {p}  -> ERROR {type(e).__name__}: {str(e)[:120]}")

    L.append("")
    L.append("--- 3) Driver check (read-only) ---")
    if not driver:
        L.append("Router is not connected, so this part could not be checked. Connect in the Router tab first.")
    else:
        L.append(f"Driver class: {type(driver).__name__}   info: {getattr(driver, 'info', '')}   "
                 f"can_control: {getattr(driver, 'can_control', '?')}   vendor: {getattr(driver, 'vendor', '-')}")

        def devs():
            ds = driver.devices()
            names = ", ".join(f"{d['name']}[{mask_mac(d['mac'])}]" for d in ds[:6])
            return f"{len(ds)} device mile: {names}{' ...' if len(ds) > 6 else ''}"

        def ctr():
            rx, tx = driver.counters()
            return f"rx={rx} tx={tx}"

        def wl():
            w = driver.get_wlan()
            return "; ".join(f"{x['label']}: '{x['ssid']}' enc={x['enc']} on={x['enabled']}" for x in w)

        def upt():
            from huawei import parse_uptime  # noqa: F401
            v = driver.uptime() if hasattr(driver, "uptime") else None
            if v is None:
                return "NOT FOUND (see 'uptime hints' below)"
            return f"{v} second ({v // 86400}d {v % 86400 // 3600}h {v % 3600 // 60}m)"

        _step(L, "devices()  (device list)", devs)
        _step(L, "uptime()   (how long the router has been running)", upt)
        _step(L, "counters() (WAN traffic)", ctr)
        _step(L, "get_wlan() (WiFi settings padhna)", wl)

        s, b = _gpon_session(driver)
        if s:
            L.append("")
            L.append("--- 4) Huawei GPON page samples (after login, read-only) ---")
            for p in GPON_PAGES:
                try:
                    r = s.get(b + p, timeout=8)
                    L.append(f"GET {p} -> {r.status_code} len={len(r.content)}")
                    if r.status_code < 400:
                        raw = r.content.decode("utf-8", "ignore")
                        from huawei import _unesc
                        raw = _unesc(raw)
                        L.append("     " + _snip(raw, 1400))
                        hints = _hints(raw, p)
                        if hints:
                            L.append("     hints: " + hints)
                        acts = sorted(set(re.findall(r"[\w/.]*set\.cgi\?[^\"'\s)]+|[\w/.]*\w+\.cgi", raw)))[:12]
                        if acts:
                            L.append("     cgi actions: " + " | ".join(acts))
                except Exception as e:
                    L.append(f"GET {p} -> ERROR {type(e).__name__}: {str(e)[:120]}")
    L.append("")
    L.append("=== END. Copy this whole report and share it. ===")
    return "\n".join(L)
