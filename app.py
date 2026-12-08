import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from functools import wraps

from cryptography.fernet import Fernet
from flask import Flask, jsonify, redirect, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

import requests
import diag
import ping
import speedtest
import trace
from drivers import DRIVERS
from store import get_store

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
os.makedirs(DATA, exist_ok=True)
ROUTER_FILE = os.path.join(DATA, "router.json")      # router password: stored on this laptop only, encrypted
USAGE_FILE = os.path.join(DATA, "usage.json")
KEY_FILE = os.path.join(DATA, "secret.key")
FLASK_KEY_FILE = os.path.join(DATA, "flask_secret")

store = get_store(BASE)
trace.init(os.path.join(DATA, "traces.jsonl"))
STARTED = time.time()
lock = threading.RLock()
app = Flask(__name__, static_folder=os.path.join(BASE, "static"))


def _secret(path, make):
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(make())
    return open(path, "rb").read()


app.secret_key = _secret(FLASK_KEY_FILE, lambda: secrets.token_bytes(32))
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=60 * 60 * 12)
fernet = Fernet(_secret(KEY_FILE, Fernet.generate_key))

R = {"driver": None, "conf": None, "error": None, "restart_until": 0, "last": None}
SNAP = {"configured": False, "connected": False, "devices": [], "info": "", "can_control": False,
        "error": None, "restarting": False, "router_uptime": None}


# ================= router login (encrypted on this laptop) =================
def load_router():
    if not os.path.exists(ROUTER_FILE):
        return None
    c = json.load(open(ROUTER_FILE))
    c["password"] = fernet.decrypt(c["password"].encode()).decode()
    return c


def save_router(c):
    c = dict(c)
    c["password"] = fernet.encrypt(c["password"].encode()).decode()
    json.dump(c, open(ROUTER_FILE, "w"))


def connect(conf):
    trace.watch(conf["ip"])
    trace.event(f"Trying to connect to router: {conf['ip']} ({conf['driver']})")
    d = DRIVERS[conf["driver"]](conf["ip"], conf["username"], conf["password"])
    try:
        d.login()
    except Exception as e:
        trace.error("Login nakam: " + str(e))
        raise
    trace.event(f"Login kamyab. {getattr(d, 'info', '') or type(d).__name__}")
    R["driver"] = d
    R["last"] = None
    R["online_prev"] = None        # new session: the first list is only a baseline, no "connected" events are created
    return d


# ================= users / log =================
def users():
    return store.get("users", [])


def add_log(who, what):
    log = store.get("log", [])
    log.insert(0, {"t": int(time.time() * 1000), "who": who, "what": what})
    store.set("log", log[:300])
    trace.add("action", f"{who}: {what}")


def current():
    uid = session.get("uid")
    if not uid:
        return None
    return next((u for u in users() if u["id"] == uid), None)  # a removed user is locked out immediately


def need(role=None):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            u = current()
            if not u:
                return jsonify(error="Login required"), 401
            if role == "admin" and u["role"] != "admin":
                return jsonify(error="Only the Admin can do this"), 403
            return f(u, *a, **k)
        return w
    return deco


def who(u):
    return f"{u['name']} ({u['id']})"


REMOTE_ACCESS = os.environ.get("REMOTE_ACCESS") == "1"     # 1 = also reachable from the internet through a tunnel (Cloudflare/Tailscale)


def via_proxy():
    return bool(request.headers.get("CF-Connecting-IP") or request.headers.get("X-Forwarded-For"))


def client_ip():
    """Behind a tunnel remote_addr is always 127.0.0.1, so the real client IP is read from the header."""
    if REMOTE_ACCESS and via_proxy():
        return (request.headers.get("CF-Connecting-IP") or request.headers.get("X-Forwarded-For", "").split(",")[0]).strip() or request.remote_addr
    return request.remote_addr


@app.before_request
def lan_only():
    """Default: home network (private IP) only. With REMOTE_ACCESS=1 the internet is allowed through a tunnel too (login required)."""
    if via_proxy() and not REMOTE_ACCESS:          # request came through a tunnel: blocked unless remote access has been enabled
        return jsonify(error="Access from the internet is disabled. To enable it, start the panel with REMOTE_ACCESS=1."), 403
    try:
        ip = ipaddress.ip_address(request.remote_addr)
        ok = ip.is_private or ip.is_loopback
    except ValueError:
        ok = False
    if not ok:
        return jsonify(error="This panel can only be opened from the home network."), 403
    if request.method in ("POST", "DELETE") and not request.is_json:
        return jsonify(error="Bad request"), 400


# ================= schedule / usage =================
def sched_active(s):
    if not s or not s.get("on"):
        return False
    def m(x):
        h, mi = x.split(":")
        return int(h) * 60 + int(mi)
    a, b, lt = m(s["from"]), m(s["to"]), time.localtime()
    n = lt.tm_hour * 60 + lt.tm_min
    return (a <= n < b) if a <= b else (n >= a or n < b)


def usage():
    u = {"pkg": 0, "used_bytes": 0, "month": time.strftime("%Y-%m")}
    if os.path.exists(USAGE_FILE):
        u.update(json.load(open(USAGE_FILE)))
    if u["month"] != time.strftime("%Y-%m"):
        u.update(used_bytes=0, month=time.strftime("%Y-%m"))
    return u


def save_usage(u):
    json.dump(u, open(USAGE_FILE, "w"))


# ================= background poller (router se data, schedule lagana) =================
def poll_once():
    with lock:
        now = time.time()
        conf = R["conf"]
        SNAP["configured"] = bool(conf)
        SNAP["restarting"] = now < R["restart_until"]
        if not conf:
            SNAP["connected"] = False
            return
        d = R["driver"]
        if not d:
            try:
                d = connect(conf)
                R["error"] = None
            except Exception as e:
                R["error"] = "Could not reach router: " + str(e)
                if R.get("err_logged") != R["error"]:
                    R["err_logged"] = R["error"]
                    trace.error(R["error"])
                SNAP.update(connected=False, error=R["error"])
                return
        try:
            devs = d.devices()
        except Exception as e:
            if isinstance(e, requests.RequestException):      # connection lost: log in again
                R["driver"], R["error"] = None, "Lost connection to router: " + str(e)
                SNAP.update(connected=False, error=R["error"])
            else:                                             # connection fine, only the page could not be understood
                R["error"] = str(e)
                SNAP.update(connected=True, error=R["error"], devices=[])
            if R.get("err_logged") != R["error"]:
                R["err_logged"] = R["error"]
                trace.error(R["error"])
            return
        R["err_logged"] = None

        # --- schedule + manual block lagana ---
        sched, manual = store.get("schedules", {}), set(store.get("manual_blocked", []))
        if getattr(d, "can_control", True):
            blocked = {x["mac"] for x in devs if x["blocked"]}
            retry = R.setdefault("block_retry", {})
            for mac in set(sched) | manual:
                want = mac in manual or sched_active(sched.get(mac))
                if want != (mac in blocked):
                    if now < retry.get(mac, 0):          # failed earlier: do not hammer a weak ONT repeatedly
                        continue
                    try:
                        d.set_block(mac, want)
                        retry.pop(mac, None)
                        for x in devs:
                            if x["mac"] == mac:
                                x["blocked"] = want
                    except Exception as ex:
                        retry[mac] = now + 60
                        trace.error(f"Problem applying schedule/block ({mac}): {ex}")
                else:
                    R.get("block_retry", {}).pop(mac, None)

        if hasattr(d, "uptime") and now - R.get("up_at", 0) > 60:
            R["up_at"] = now
            try:
                v = d.uptime()
            except Exception:
                v = None
            if v is not None:
                R["up_val"], R["up_base"] = v, now
        if R.get("up_val") is not None:       # advances by itself within the 60-second window
            SNAP["router_uptime"] = int(R["up_val"] + now - R["up_base"])
        else:
            SNAP["router_uptime"] = None

        names = store.get("names", {})
        # --- remember every device that ever connected (so offline ones are shown too) ---
        known, changed, seen_now = store.get("known_devices", {}), False, {x["mac"] for x in devs}
        for x in devs:
            on = x.get("online", True)
            k = known.get(x["mac"], {})
            nm = x["name"] if x["name"] not in ("(naam nahi)", "(no name)", "(blocked device)") else k.get("name", x["name"])
            rec = {"name": nm, "ip": x["ip"] or k.get("ip", ""), "last": int(now * 1000) if on else k.get("last", 0),
                   "first": k.get("first") or int(now * 1000)}
            if on and (k.get("name"), k.get("ip")) != (rec["name"], rec["ip"]) or x["mac"] not in known:
                changed = True
            if on and now - k.get("last", 0) / 1000 > 300 or "first" not in k:
                changed = True
            known[x["mac"]] = rec if (on or not k) else {**k, "name": rec["name"], "first": rec["first"]}
            x["name"] = nm
        for mac, k in known.items():
            if mac not in seen_now:
                devs.append({"name": k.get("name", mac), "ip": k.get("ip", ""), "mac": mac, "blocked": mac in manual, "online": False})
        if changed:
            store.set("known_devices", known)
        last = {m: k.get("last", 0) for m, k in known.items()}
        track_history(devs, known, now)
        hist = store.get("dev_history", {})
        approx = store.get("dev_approx", {})
        SNAP.update(
            connected=True, error=None,
            info=getattr(d, "info", ""), can_control=getattr(d, "can_control", True),
            devices=[{"mac": x["mac"], "ip": x["ip"], "name": names.get(x["mac"]) or x["name"],
                      "blocked": x["blocked"], "manual": x["mac"] in manual, "online": x.get("online", True),
                      "last_seen": last.get(x["mac"], 0),
                      "first_seen": known.get(x["mac"], {}).get("first", 0),
                      "since": _since(hist.get(x["mac"]), x.get("online", True)),
                      "since_approx": bool(approx.get(x["mac"])) and approx.get(x["mac"]) == _since(hist.get(x["mac"]), x.get("online", True)),
                      "sched": sched.get(x["mac"]),
                      "sched_now": bool(sched_active(sched.get(x["mac"])))} for x in devs])



HIST_MAX = 120          # keep this many latest entries per device


def _since(events, online):
    """Since when a device has been online (ms), as seen by the panel. None if offline or unknown."""
    if not online or not events:
        return None
    return events[-1][0] if events[-1][1] == "on" else None


def track_history(devs, known, now):
    """Records each device's online/offline history (dev_history).
    When the panel starts (or restarts), a device that is already online gets its "online" time recorded from now
    (flagged in dev_approx: the real time may be earlier). A device that went offline while the panel was stopped gets its offline recorded."""
    cur = {x["mac"]: bool(x.get("online", True)) for x in devs}
    prev = R.get("online_prev")
    R["online_prev"] = cur
    t = int(now * 1000)
    hist = store.get("dev_history", {})
    approx = store.get("dev_approx", {})
    dirty = False
    if prev is None:
        for mac, on in cur.items():
            h = hist.setdefault(mac, [])
            last = h[-1][1] if h else None
            if on and last != "on":
                h.append([t, "on"]); approx[mac] = t; dirty = True
            elif not on and last == "on":
                h.append([known.get(mac, {}).get("last") or t, "off"]); approx.pop(mac, None); dirty = True
            if not h:
                hist.pop(mac, None)
    else:
        for mac, on in cur.items():
            was = prev.get(mac)
            if on and not was:
                kind = "on"
            elif was and not on:
                kind = "off"
            else:
                continue
            h = hist.setdefault(mac, [])
            h.append([t, kind])
            del h[:-HIST_MAX]
            approx.pop(mac, None)
            dirty = True
    if dirty:
        store.set("dev_history", hist)
        store.set("dev_approx", approx)


def sessions(events, now_ms):
    """[[on, off|None], ...] built from events. If the first event is off, the earlier on is unknown."""
    out, start = [], None
    for t, k in events or []:
        if k == "on":
            start = t
        elif k == "off":
            out.append([start, t])
            start = None
    if start is not None:
        out.append([start, None])
    return out


def poller():
    while True:
        try:
            poll_once()
        except Exception as e:
            print("poll error:", e)
        d = R.get("driver")
        time.sleep(getattr(d, "poll_every", 5) if d else 5)


def refresh_now():
    try:
        poll_once()
    except Exception:
        pass


def driver_or_error():
    d = R["driver"]
    if not d:
        raise Exception("Router is not connected. Go to the Router tab and connect.")
    return d


# ================= routes =================
@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# ================= Android app download (APK) =================
APK_NAME = "smart-wifi-manager.apk"
APK_PATH = os.path.join(BASE, "apk", APK_NAME)
APK_URL = os.environ.get("APK_URL", "").strip()      # optional: link of the APK elsewhere (e.g. a GitHub release)


@app.get("/api/app-info")
def app_info():
    """Tells the page whether an Android app can be downloaded. No login needed (it contains no secrets)."""
    if os.path.isfile(APK_PATH):
        return jsonify(available=True, url="/download/" + APK_NAME, size_mb=round(os.path.getsize(APK_PATH) / 1048576, 1))
    if APK_URL:
        return jsonify(available=True, url="/download/" + APK_NAME, size_mb=None)
    return jsonify(available=False)


@app.get("/download/" + APK_NAME)
def download_apk():
    if os.path.isfile(APK_PATH):
        r = send_from_directory(os.path.dirname(APK_PATH), APK_NAME, mimetype="application/vnd.android.package-archive",
                                as_attachment=True, download_name=APK_NAME)
        r.headers["Cache-Control"] = "no-store"
        return r
    if APK_URL:
        return redirect(APK_URL)
    return jsonify(error="The Android app has not been added yet. Put smart-wifi-manager.apk in the apk folder."), 404


@app.get("/sw.js")
def service_worker():
    r = send_from_directory(app.static_folder, "sw.js", mimetype="text/javascript")
    r.headers["Cache-Control"] = "no-cache"
    return r


def lan_url():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return f"http://{ip}:{PORT}"


@app.get("/api/state")
def state():
    u = current()
    return jsonify(setup_needed=not users(), lan_url=lan_url(),
                   me={"name": u["name"], "id": u["id"], "role": u["role"]} if u else None,
                   drivers={k: v.label for k, v in DRIVERS.items()})


@app.post("/api/setup")
def setup():
    if users():
        return jsonify(error="Setup has already been done"), 400
    j = request.get_json()
    name, uid, pin = j.get("name", "").strip(), j.get("id", "").strip().lower(), j.get("pin", "")
    if not name or not uid or len(pin) < 4:
        return jsonify(error="Enter a name, an ID and a PIN of at least 4 characters"), 400
    store.set("users", [{"name": name, "id": uid, "role": "admin", "h": generate_password_hash(pin)}])
    session.permanent, session["uid"] = True, uid
    add_log(f"{name} ({uid})", "Admin created")
    return jsonify(ok=True)


FAILS = {}


@app.post("/api/login")
def login():
    ip, now = client_ip(), time.time()
    n, until = FAILS.get(ip, (0, 0))
    if now < until:
        return jsonify(error=f"Too many wrong attempts. Try again in {int(until - now)} seconds."), 429
    j = request.get_json()
    uid, pin = j.get("id", "").strip().lower(), j.get("pin", "")
    u = next((x for x in users() if x["id"] == uid), None)
    if not u or not check_password_hash(u["h"], pin):
        n += 1
        FAILS[ip] = (0, now + 30) if n >= 5 else (n, 0)
        return jsonify(error="Wrong ID or PIN. Only users who have been added can sign in."), 401
    FAILS.pop(ip, None)
    session.permanent, session["uid"] = True, uid
    add_log(who(u), "Login kiya")
    return jsonify(ok=True)


@app.post("/api/logout")
@need()
def logout(u):
    add_log(who(u), "Logout kiya")
    session.clear()
    return jsonify(ok=True)


@app.get("/api/snapshot")
@need()
def snapshot(u):
    out = dict(SNAP)
    out.update(               router=(R["conf"] or {}).get("ip"), driver=(R["conf"] or {}).get("driver"),
               restart_left=max(int(R["restart_until"] - time.time()), 0),
               recent=store.get("log", [])[:5])
    return jsonify(out)


# ----- router connect / restart -----
@app.post("/api/router/connect")
@need("admin")
def router_connect(u):
    j = request.get_json()
    conf = {"driver": j.get("driver", "auto"), "ip": j.get("ip", "").strip(),
            "username": j.get("username", ""), "password": j.get("password", "")}
    if conf["driver"] not in DRIVERS or not conf["ip"]:
        return jsonify(error="Enter the router type and IP"), 400
    with lock:
        try:
            connect(conf)
        except Exception as e:
            return jsonify(error=f"Could not connect: {e}"), 400
        R["conf"], R["error"], R["restart_until"] = conf, None, 0
        save_router(conf)
    add_log(who(u), f"Router connect kiya ({conf['ip']}, {conf['driver']})")
    refresh_now()
    return jsonify(ok=True)


@app.post("/api/router/disconnect")
@need("admin")
def router_disconnect(u):
    with lock:
        R.update(conf=None, driver=None)
        if os.path.exists(ROUTER_FILE):
            os.remove(ROUTER_FILE)
        SNAP.update(configured=False, connected=False, devices=[])
    add_log(who(u), "Router disconnect kiya")
    return jsonify(ok=True)


@app.post("/api/router/restart")
@need("admin")
def router_restart(u):
    with lock:
        try:
            driver_or_error().reboot()
        except Exception as e:
            return jsonify(error=str(e)), 400
        R["driver"], R["restart_until"], R["up_val"] = None, time.time() + 150, None
        SNAP.update(connected=False)
    add_log(who(u), "Router restart kiya")
    return jsonify(ok=True)


# ----- devices -----
@app.post("/api/device/block")
@need()
def device_block(u):
    j = request.get_json()
    mac, block = j["mac"], bool(j["block"])
    own = {request.remote_addr, lan_url().split("//")[1].split(":")[0]}
    if block and any(x["mac"] == mac and x["ip"] in own for x in SNAP["devices"]):
        return jsonify(error="This is the laptop running the panel or your own device, it cannot be blocked."), 400
    with lock:
        manual = set(store.get("manual_blocked", []))
        (manual.add if block else manual.discard)(mac)
        try:
            d = driver_or_error()
            d.set_block(mac, block or sched_active(store.get("schedules", {}).get(mac)))
        except Exception as e:
            return jsonify(error=str(e)), 400
        store.set("manual_blocked", sorted(manual))
    name = next((x["name"] for x in SNAP["devices"] if x["mac"] == mac), mac)
    add_log(who(u), f"{name} {'block' if block else 'unblock'} kiya")
    refresh_now()
    return jsonify(ok=True)


@app.post("/api/device/rename")
@need("admin")
def device_rename(u):
    j = request.get_json()
    name = j.get("name", "").strip()
    if not name:
        return jsonify(error="Enter a name"), 400
    names = store.get("names", {})
    old = next((x["name"] for x in SNAP["devices"] if x["mac"] == j["mac"]), j["mac"])
    names[j["mac"]] = name
    store.set("names", names)
    add_log(who(u), f'Device renamed from "{old}" to "{name}"')
    refresh_now()
    return jsonify(ok=True)


@app.post("/api/device/schedule")
@need("admin")
def device_schedule(u):
    j = request.get_json()
    sched = store.get("schedules", {})
    name = next((x["name"] for x in SNAP["devices"] if x["mac"] == j["mac"]), j["mac"])
    if j.get("on"):
        sched[j["mac"]] = {"on": True, "from": j["from"], "to": j["to"]}
        add_log(who(u), f"{name} schedule: blocked from {j['from']} to {j['to']}")
    else:
        sched.pop(j["mac"], None)
        add_log(who(u), f"{name} schedule turned off")
    store.set("schedules", sched)
    refresh_now()
    return jsonify(ok=True)



@app.get("/api/device/history")
@need()
def device_history(u):
    mac = request.args.get("mac", "")
    ev = store.get("dev_history", {}).get(mac, [])
    now = int(time.time() * 1000)
    k = store.get("known_devices", {}).get(mac, {})
    ses = sessions(ev, now)
    day = now - 86400_000
    today = sum((e or now) - max(s or 0, day) for s, e in ses if s and (e or now) > day)
    return jsonify(events=ev[-60:][::-1], sessions=ses[-20:][::-1], first_seen=k.get("first", 0),
                   last_seen=k.get("last", 0), online_24h=int(max(today, 0) / 1000),
                   approx=store.get("dev_approx", {}).get(mac, 0))


# ----- speed test (laptop se, kai connections) -----
SPEED = {"phase": "idle", "live": 0, "progress": 0, "candidates": [], "result": None, "error": None}
SPEED_CANCEL = threading.Event()
SPEED_THREAD = None


def save_speed(row):
    h = store.get("speed_history", [])
    h.insert(0, row)
    store.set("speed_history", h[:30])


def _speed_job(by):
    res = speedtest.run(SPEED, SPEED_CANCEL, servers=SPEED.get("_servers"))
    if res:
        res["by"] = by
        save_speed(res)
        add_log(by, f"Speed test (laptop): {res['dl']} Mbps down" + (f", {res['ul']} up" if res.get("ul") is not None else ""))


@app.post("/api/speed/start")
@need()
def speed_start(u):
    global SPEED_THREAD
    if SPEED_THREAD and SPEED_THREAD.is_alive():
        return jsonify(error="A speed test is already running"), 400
    SPEED_CANCEL.clear()
    j = request.get_json(silent=True) or {}
    allsv = speedtest.load_servers(os.path.join(DATA, "servers.json"))
    pick = [x for x in allsv if x["id"] == j.get("server")] if j.get("server") not in (None, "", "auto") else allsv
    if not pick:
        return jsonify(error="This server is not in the list"), 400
    SPEED["_servers"] = pick
    SPEED.update(phase="pick", live=0, progress=0, candidates=[], result=None, error=None, server=None, server_info=None, dl=None)
    SPEED_THREAD = threading.Thread(target=_speed_job, args=(who(u),), daemon=True)
    SPEED_THREAD.start()
    return jsonify(ok=True)


@app.post("/api/speed/cancel")
@need()
def speed_cancel(u):
    SPEED_CANCEL.set()
    return jsonify(ok=True)


@app.get("/api/speed/status")
@need()
def speed_status(u):
    return jsonify({k: v for k, v in SPEED.items() if not k.startswith("_")})


@app.get("/api/speed/servers")
@need()
def speed_servers(u):
    return jsonify(servers=[{"id": x["id"], "name": x["name"], "company": x.get("company", ""), "where": x.get("where", "")}
                            for x in speedtest.load_servers(os.path.join(DATA, "servers.json"))])


@app.get("/api/speed/me")
@need()
def speed_me(u):
    return jsonify(speedtest.my_connection())


@app.get("/api/speed/history")
@need()
def speed_history(u):
    return jsonify(history=store.get("speed_history", []))


@app.post("/api/speed/save")
@need()
def speed_save(u):
    """The result of a browser (this device) test is also stored in the shared history for all devices."""
    j = request.get_json()
    try:
        row = {"t": int(time.time() * 1000), "kind": "browser", "by": who(u), "server": "Cloudflare (browser)", "server_info": j.get("server_info") if isinstance(j.get("server_info"), dict) else None,
               "ping": float(j["ping"]), "dl": round(float(j["dl"]), 2), "ul": round(float(j["ul"]), 2)}
    except (KeyError, TypeError, ValueError):
        return jsonify(error="Invalid result"), 400
    save_speed(row)
    return jsonify(ok=True)


# ----- users (parental control) -----
@app.get("/api/users")
@need("admin")
def users_list(u):
    return jsonify(users=[{"name": x["name"], "id": x["id"], "role": x["role"]} for x in users()])


@app.post("/api/users")
@need("admin")
def users_add(u):
    j = request.get_json()
    name, uid, pin = j.get("name", "").strip(), j.get("id", "").strip().lower(), j.get("pin", "")
    role = "admin" if j.get("role") == "admin" else "member"
    if not name or not uid:
        return jsonify(error="Enter a name and an ID"), 400
    if len(pin) < 4:
        return jsonify(error="PIN must be at least 4 characters"), 400
    us = users()
    if any(x["id"] == uid for x in us):
        return jsonify(error="This ID already exists"), 400
    us.append({"name": name, "id": uid, "role": role, "h": generate_password_hash(pin)})
    store.set("users", us)
    add_log(who(u), f"Added {name} ({uid}) as {'Admin' if role == 'admin' else 'Member'}")
    return jsonify(ok=True)


@app.delete("/api/users/<uid>")
@need("admin")
def users_del(u, uid):
    us = users()
    t = next((x for x in us if x["id"] == uid), None)
    if not t:
        return jsonify(error="User not found"), 404
    if uid == u["id"]:
        return jsonify(error="You cannot remove yourself"), 400
    store.set("users", [x for x in us if x["id"] != uid])
    add_log(who(u), f"Removed {t['name']} ({uid})")
    return jsonify(ok=True)


# ================= WiFi (WLAN): Admin only =================
def _ssid_ok(v):
    if not v or any(ord(c) < 32 or ord(c) == 127 for c in v):
        return False
    return 1 <= len(v.encode("utf-8")) <= 32


def _key_ok(v):
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return True
    return 8 <= len(v) <= 63 and all(32 <= ord(c) < 127 for c in v)


@app.get("/api/wlan")
@need("admin")
def wlan_get(u):
    try:
        wl = driver_or_error().get_wlan()
    except Exception as e:
        return jsonify(error=str(e)), 400
    return jsonify(wlans=wl, admin=True)


@app.post("/api/wlan/set")
@need("admin")
def wlan_set(u):
    j = request.get_json()
    ssid = j.get("ssid")
    key = j.get("key")
    with lock:
        try:
            d = driver_or_error()
            cur = next((w for w in d.get_wlan() if w["id"] == j.get("id")), None)
        except Exception as e:
            return jsonify(error=str(e)), 400
        if not cur:
            return jsonify(error="This WiFi was not found, reload the page"), 400
        enabled = cur["enabled"] if j.get("enabled") is None else bool(j["enabled"])
        hidden = cur["hidden"] if j.get("hidden") is None else bool(j["hidden"])
        new_ssid = cur["ssid"] if ssid is None else str(ssid)
        if not _ssid_ok(new_ssid):
            return jsonify(error="WiFi name must be 1 to 32 characters (not empty)"), 400
        new_key = cur["key"]
        if key not in (None, ""):
            key = str(key)
            if cur["enc"] == "none":
                return jsonify(error="This WiFi is open (no password). Enable security from the router settings."), 400
            if not _key_ok(key):
                return jsonify(error="Password must be 8 to 63 characters (English letters, numbers, symbols)"), 400
            new_key = key
        changes = []
        if new_ssid != cur["ssid"]:
            changes.append(f'name "{cur["ssid"]}" to "{new_ssid}"')
        if new_key != cur["key"]:
            changes.append("password")
        if enabled != cur["enabled"]:
            changes.append("turned on" if enabled else "turned off")
        if hidden != cur["hidden"]:
            changes.append("hidden" if hidden else "made visible")
        if not changes:
            return jsonify(error="Nothing changed"), 400
        try:
            d.set_wlan(cur["id"], new_ssid, new_key, cur["enc"], hidden, enabled)
        except Exception as e:
            trace.error(f"Problem changing WiFi ({cur['label']}): {e}")
            return jsonify(error=str(e)), 400
    add_log(who(u), f"WiFi {cur['label']} changed: " + ", ".join(changes))
    return jsonify(ok=True, changed=changes)


# ================= Ping =================
@app.post("/api/ping/start")
@need()
def ping_start(u):
    j = request.get_json()
    try:
        return jsonify(id=ping.start(j.get("host"), j.get("count", 6), who(u)))
    except (ValueError, RuntimeError) as e:
        return jsonify(error=str(e)), 400


@app.post("/api/ping/quick")
@need()
def ping_quick(u):
    """Four quick checks: router, DNS (8.8.8.8, 1.1.1.1) and google.com. Shows whether the problem is at home or on the internet."""
    targets = [("Google DNS", "8.8.8.8"), ("Cloudflare DNS", "1.1.1.1"), ("google.com", "google.com")]
    rip = (R["conf"] or {}).get("ip")
    if rip and rip.split(":")[0].replace(".", "").isdigit():
        targets.insert(0, ("Router", rip.split(":")[0]))
    out = []
    for label, host in targets:
        try:
            out.append({"label": label, "host": host, "id": ping.start(host, 4, who(u))})
        except (ValueError, RuntimeError) as e:
            out.append({"label": label, "host": host, "error": str(e)})
    return jsonify(jobs=out)


@app.get("/api/ping/<jid>")
@need()
def ping_status(u, jid):
    st = ping.status(jid)
    return (jsonify(st) if st else (jsonify(error="Ping not found"), 404))


@app.post("/api/ping/<jid>/cancel")
@need()
def ping_cancel(u, jid):
    ping.cancel(jid)
    return jsonify(ok=True)


# ----- traces + diagnostics -----
@app.get("/api/traces")
@need("admin")
def traces_get(u):
    return jsonify(rows=trace.get(int(request.args.get("since", 0)), request.args.get("kind")),
                   router=(R["conf"] or {}).get("ip"), connected=SNAP.get("connected", False))


@app.post("/api/traces/clear")
@need("admin")
def traces_clear(u):
    trace.clear()
    trace.event(f"Traces saaf kiye ({who(u)})")
    return jsonify(ok=True)


@app.post("/api/diagnostics")
@need("admin")
def diagnostics(u):
    conf = R["conf"]
    ip = (request.get_json() or {}).get("ip") or (conf or {}).get("ip")
    if not ip:
        return jsonify(error="Enter the router IP or connect first"), 400
    trace.watch(ip)
    trace.event("Diagnostics run")
    with lock:
        text = diag.run(ip, conf, R["driver"])
    return jsonify(report=text)


@app.get("/api/log")
@need()
def log_get(u):
    return jsonify(log=store.get("log", []))


@app.post("/api/package")
@need("admin")
def package(u):
    j = request.get_json()
    p = usage()
    p["pkg"] = float(j.get("pkg") or 0)
    if j.get("used_gb") not in (None, ""):
        p["used_bytes"] = float(j["used_gb"]) * 1e9
    save_usage(p)
    add_log(who(u), "Package setting badli")
    return jsonify(ok=True)


PORT = int(os.environ.get("PORT", 5000))

if __name__ == "__main__":
    R["conf"] = load_router()
    threading.Thread(target=poller, daemon=True).start()
    print("\n  On this laptop: http://127.0.0.1:%d" % PORT)
    print("  On mobile:      %s   (same WiFi as the laptop)\n" % lan_url())
    app.run(host=os.environ.get("HOST", "0.0.0.0"), port=PORT, threaded=True)
