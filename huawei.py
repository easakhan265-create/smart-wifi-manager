"""Huawei drivers.

Huawei routers come in three different kinds, each with its own web interface:
  1) HiLink  : LTE/5G WiFi (B315, B525, B535, B618, B715, B818, E5573, E5785, H122, 5G CPE ...)
  2) GPON ONT: ISP-supplied fiber box (HG8145V5, HG8245H, HG8546M, EG8145V5, HG8010H ...)  [PTCL, Nayatel, StormFiber]
  3) Newer WiFi routers (WS5200, AX2/AX3, Mesh): they use their own closed (encrypted) API -> not supported yet.

IMPORTANT: These drivers are written against Huawei's well-known web API but have NOT been tested on a real
Huawei device. Small differences between firmware versions are possible. If something does not work, run probe_huawei.py
and share the result so the driver can be adjusted accordingly.
"""
import base64
import hashlib
import re
import xml.etree.ElementTree as ET

import requests


def _b64(s):
    return base64.b64encode(s.encode()).decode()


class HiLinkError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"Router error {code} {msg}".strip())
        self.code = str(code)


# =====================================================================
#  1) HiLink (LTE / 5G)
# =====================================================================
class HuaweiHiLinkDriver:
    label = "Huawei HiLink (B315, B525, B618, E5573, 5G CPE...)"
    family = "HiLink"
    can_control = True

    def __init__(self, ip, username, password):
        self.base = f"http://{ip}"
        self.user, self.pw = username or "admin", password
        self.s = requests.Session()
        self.token = ""

    # ---- token / request ----
    def _fresh(self):
        r = self.s.get(self.base + "/api/webserver/SesTokInfo", timeout=6)
        root = ET.fromstring(r.text)
        ses, tok = root.findtext("SesInfo") or "", root.findtext("TokInfo") or ""
        if ses:
            self.s.cookies.set("SessionID", ses.replace("SessionID=", ""))
        self.token = tok

    def _update_token(self, r):
        for h in ("__RequestVerificationTokenone", "__RequestVerificationToken"):
            if r.headers.get(h):
                self.token = r.headers[h].split("#")[0]
                return

    def _req(self, path, body=None, retry=True):
        hdr = {"__RequestVerificationToken": self.token,
               "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
        if body is None:
            r = self.s.get(self.base + path, headers=hdr, timeout=8)
        else:
            r = self.s.post(self.base + path, data=body.encode(), headers=hdr, timeout=8)
        self._update_token(r)
        root = ET.fromstring(r.text)
        if root.tag == "error":
            err = HiLinkError(root.findtext("code"), root.findtext("message") or "")
            if retry and err.code in ("125001", "125002", "125003"):   # token expire
                self._fresh()
                return self._req(path, body, retry=False)
            raise err
        return root

    @staticmethod
    def _wrap(children):
        return '<?xml version="1.0" encoding="UTF-8"?><request>' + children + "</request>"

    # ---- login ----
    def login(self):
        self._fresh()
        h1 = _b64(hashlib.sha256(self.pw.encode()).hexdigest())
        pw = _b64(hashlib.sha256((self.user + h1 + self.token).encode()).hexdigest())
        try:
            root = self._req("/api/user/login", self._wrap(
                f"<Username>{self.user}</Username><Password>{pw}</Password><password_type>4</password_type>"))
        except HiLinkError as e:
            if e.code in ("108006", "108007"):
                raise Exception("Wrong username or password.")
            if e.code == "108003":
                raise Exception("Someone else is already logged in (the router allows only one login at a time).")
            raise
        if (root.text or "").strip() != "OK":
            raise Exception("Login failed.")

    # ---- devices / speed ----
    def devices(self):
        blocked = self._blocked_macs()
        try:
            root = self._req("/api/lan/HostInfo")
        except HiLinkError:
            root = self._req("/api/wlan/host-list")
        out = []
        for h in root.iter("Host"):
            mac = (h.findtext("MacAddress") or "").upper()
            if not mac or h.findtext("Active") == "0":
                continue
            out.append({"name": h.findtext("HostName") or "(no name)", "ip": h.findtext("IpAddress") or "",
                        "mac": mac, "blocked": mac in blocked})
        return out

    def counters(self):
        r = self._req("/api/monitoring/traffic-statistics")
        return int(r.findtext("TotalDownload") or 0), int(r.findtext("TotalUpload") or 0)

    def reboot(self):
        self._req("/api/device/control", self._wrap("<Control>1</Control>"))

    # ---- block (WiFi MAC filter, "deny" mode) ----
    def _blocked_macs(self):
        macs = set()
        try:
            root = self._req("/api/wlan/multi-macfilter-settings")
        except Exception:
            return macs
        for ssid in root.iter("Ssid"):
            if ssid.findtext("WifiMacFilterStatus") == "2":
                macs |= {(e.text or "").upper() for e in ssid if e.tag.startswith("WifiMacFilterMac") and e.text}
        return macs

    def set_block(self, mac, block):
        mac = mac.upper()
        root = self._req("/api/wlan/multi-macfilter-settings")
        ssids = root.find("Ssids")
        if ssids is None:
            raise Exception("This router has no WiFi MAC filter option.")
        for ssid in ssids.findall("Ssid"):
            st = ssid.find("WifiMacFilterStatus")
            slots = [e for e in ssid if e.tag.startswith("WifiMacFilterMac")]
            if st is None:
                continue
            if st.text == "1":
                raise Exception("The router's MAC filter is in 'allow only these' mode. Do not change it from here.")
            if block:
                if any((e.text or "").upper() == mac for e in slots):
                    continue
                free = next((e for e in slots if not (e.text or "").strip()), None)
                if free is None:
                    raise Exception("The MAC filter list is full (the router blocks only 10 devices).")
                free.text, st.text = mac, "2"
            else:
                for e in slots:
                    if (e.text or "").upper() == mac:
                        e.text = ""
                if not any((e.text or "").strip() for e in slots):
                    st.text = "0"
        self._req("/api/wlan/multi-macfilter-settings", self._wrap(ET.tostring(ssids, encoding="unicode")))

    # ---- WLAN (naam + password) ----
    def get_wlan(self):
        b = self._req("/api/wlan/basic-settings")
        s = self._req("/api/wlan/security-settings")
        mode = (s.findtext("WifiAuthmode") or "").upper()
        enc = "none" if mode == "OPEN" else "psk2"
        return [{"id": "main", "label": "WiFi", "ssid": b.findtext("WifiSsid") or "",
                 "key": s.findtext("WifiWpapsk") or "", "enc": enc,
                 "hidden": (b.findtext("WifiHide") or b.findtext("WifiBroadcast") or "0") in ("1",) and b.find("WifiHide") is not None,
                 "enabled": (b.findtext("WifiEnable") or "1") == "1"}]

    def set_wlan(self, id, ssid, key, enc, hidden, enabled):
        cur = self.get_wlan()[0]
        if enc != cur["enc"]:
            raise Exception("The security type of this router cannot be changed from here. Change only the name and password.")
        b = self._req("/api/wlan/basic-settings")
        s = self._req("/api/wlan/security-settings")
        b.find("WifiSsid").text = ssid
        if b.find("WifiEnable") is not None:
            b.find("WifiEnable").text = "1" if enabled else "0"
        if b.find("WifiHide") is not None:
            b.find("WifiHide").text = "1" if hidden else "0"
        if enc != "none" and s.find("WifiWpapsk") is not None:
            s.find("WifiWpapsk").text = key
        self._req("/api/wlan/basic-settings", self._wrap("".join(ET.tostring(c, encoding="unicode") for c in b)))
        self._req("/api/wlan/security-settings", self._wrap("".join(ET.tostring(c, encoding="unicode") for c in s)))



_LOGIN_PAGE = re.compile(r"""(?is)(name=["']?(?:UserName|PassWord)["' >])|(action=["'][^"']*login\.cgi)""")


def _is_login_page(text):
    """When the session expires the router sends back the login page."""
    return bool(_LOGIN_PAGE.search(text[:20000]))


# ---- uptime parsing: it comes in different forms depending on the Huawei firmware ----
_UP_KEY = r"(?:up\s*_?\s*time|run(?:ning)?\s*_?\s*time|device\s*run\s*time|sys\s*up)"
_UP_NUM = re.compile(r"(?i)" + _UP_KEY + r"""["'\]\s:=,>()<\/a-z]{0,40}?(\d{1,10})(?![\d:.])""")
_UP_HUMAN = re.compile(r"(?i)" + _UP_KEY + r"[^0-9]{0,80}((?:\d+\s*(?:days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b[\s,]*)+)")
_UP_CLOCK = re.compile(r"(?i)" + _UP_KEY + r"[^0-9]{0,80}(?:(\d+)\s*days?[\s,]*)?(\d{1,3}):(\d{2}):(\d{2})")
_UNIT = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def parse_uptime(text):
    """Extracts the router uptime (seconds) from page text. None if not found.
    Accepted forms:  UpTime = "93784"  |  "1 day 2 hours 3 minutes"  |  "1 day, 02:03:04"."""
    text = " ".join(text.split())
    m = _UP_CLOCK.search(text)
    if m:
        d, h, mi, se = (int(x or 0) for x in m.groups())
        return d * 86400 + h * 3600 + mi * 60 + se
    m = _UP_HUMAN.search(text)
    if m:
        tot = sum(int(n) * _UNIT[u[0].lower()] for n, u in re.findall(r"(\d+)\s*([a-zA-Z]+)", m.group(1)))
        if tot:
            return tot
    m = _UP_NUM.search(text)
    if m:
        v = int(m.group(1))
        if 0 < v < 10 * 365 * 86400:
            return v
    return None


class ParseError(Exception):
    """The page was received but could not be understood (the connection to the router is fine)."""


_ESC = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_MAC = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_MAC_ANY = re.compile(r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
_SKIP = {"active", "inactive", "online", "offline", "ethernet", "wireless", "wifi", "dhcp", "static", "usb", "lan",
         "phone", "pc", "stb", "other", "unknown", "--", "-", "", "true", "false", "0", "1", "ipv4", "ipv6"}


def _unesc(s):
    """Huawei pages write '.' and ':' etc. as \\x2e, \\x3a. This turns them back into real characters."""
    return _ESC.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), s)


def _parse_devices(text):
    out, seen = [], set()

    def add(fields, segment):
        ip = next((f for f in fields if _IP.match(f)), "")
        mac = next((f for f in fields if _MAC.match(f)), "")
        if not mac:
            m = _MAC_ANY.search(segment)
            mac = m.group(1) if m else ""
        if not mac:
            return
        mac = mac.replace("-", ":").upper()
        if mac in seen or mac.startswith(("FF:FF", "01:00:5E")):
            return
        online = not any(f.lower() == "offline" for f in fields)
        name = ""
        if len(fields) > 9 and fields[9].strip().lower() not in _SKIP and not _IP.match(fields[9]):
            name = fields[9].strip()          # in the standard Huawei USERDevice the 10th field is HostName
        if not name:
            name = next((f for f in fields if f.strip().lower() not in _SKIP and not _IP.match(f) and not _MAC.match(f)
                         and "InternetGatewayDevice" not in f and not re.match(r"^(SSID|LAN|ETH)\d*$", f, re.I)
                         and not re.match(r"^\d+$", f) and len(f) > 1), "(no name)")
        seen.add(mac)
        out.append({"name": name, "ip": ip, "mac": mac, "blocked": False, "online": online})

    starts = [m.start() for m in re.finditer(r"new\s+\w*Device\w*\s*\(", text)]
    for i, st in enumerate(starts):
        seg = text[st: starts[i + 1] if i + 1 < len(starts) else st + 1500]
        add(re.findall(r'"([^"]*)"', seg) or re.findall(r"'([^']*)'", seg), seg)
    if not out:                                # second format: look for a MAC in every line
        for line in text.splitlines():
            if _MAC_ANY.search(line):
                add(re.findall(r'["\']([^"\']*)["\']', line), line)
    return out

# =====================================================================
#  2) GPON ONT (HG8145V5, HG8245H, HG8546M ...)
# =====================================================================
class HuaweiGponDriver:
    label = "Huawei GPON ONT (HG8145V5, HG8245H, HG8546M...)"
    family = "GPON"
    can_control = True
    upnp_counters = True       # speed via UPnP without disturbing the web server

    def __init__(self, ip, username, password):
        self.base = f"http://{ip}"
        self.user, self.pw = username or "root", password
        self.s = requests.Session()

    def login(self):
        tok = self.s.get(self.base + "/asp/GetRandCount.asp", timeout=6).content.decode("utf-8-sig", "ignore").strip()
        self.s.cookies.set("Cookie", "body:Language:english:id=-1")
        r = self.s.post(self.base + "/login.cgi", timeout=8, allow_redirects=False, data={
            "UserName": self.user, "PassWord": _b64(self.pw), "Language": "english", "x.X_HW_Token": tok})
        if "sid=" not in r.headers.get("Set-Cookie", "") and "sid=" not in "".join(self.s.cookies.values()):
            raise Exception("Login failed. The username/password is wrong, or this firmware uses a newer (encrypted) login "
                            "that is not supported yet. Share the result of probe_huawei.py.")

    poll_every = 15     # the ONT web server is weak: poll less often

    def _fetch(self, path, retry=True):
        """Fetch a page. If the session expired (login page returned), log in once more and fetch again."""
        r = self.s.get(self.base + path, timeout=10)
        text = _unesc(r.content.decode("utf-8", "ignore"))
        if retry and _is_login_page(text) and not path.endswith("GetRandCount.asp"):
            self.login()
            return self._fetch(path, retry=False)
        return r, text

    def _page(self, path):
        return self._fetch(path)[1]

    def devices(self):
        out = self._online_devices()
        try:
            blocked = set(self._filter_entries(self._page(self.MF_PAGE)))
        except Exception:
            return out
        for x in out:
            x["blocked"] = x["mac"] in blocked
        for mac in blocked - {x["mac"] for x in out}:     # so it can be unblocked even if offline
            out.append({"name": "(blocked device)", "ip": "", "mac": mac, "blocked": True, "online": False})
        return out

    def _online_devices(self):
        path = "/html/bbsp/common/GetLanUserDevInfo.asp"
        text = self._page(path)
        out = _parse_devices(text)
        if not out and "login" in text.lower()[:3000] and "USERDevice" not in text:
            self.login()                      # the session had expired
            text = self._page(path)
            out = _parse_devices(text)
        if not out and "USERDevice" in text and "new USERDevice(" not in text:
            return []                         # the list is fine, there is just no connected device
        if not out:
            sample = " ".join(text.split())
            sample = re.sub(r'(?i)(pass\w*|key|psk|token)(["\'\s:=,]+)[^"\'\s,;)]+', r"\1\2****", sample)[:350]
            raise ParseError("Could not read the device list. Page sample: " + sample)
        return out

    # ---------- router info (read-only) ----------
    def _js_calls(self, text, cls):
        out = []
        for m in re.finditer(r"new\s+" + re.escape(cls) + r"\s*\((.*?)\)\s*[,;)]", text, re.S):
            out.append([a or b for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', m.group(1))])
        return out

    def device_info(self):
        """Model, serial, hardware/software version (deviceinfo.asp)."""
        rows = self._js_calls(self._page("/html/ssmp/deviceinfo/deviceinfo.asp"), "stDeviceInfo")
        if not rows:
            raise ParseError("Could not read the model/version from deviceinfo.asp.")
        keys = ["domain", "serial", "hw_version", "sw_version", "model", "vendor", "release_time", "mac",
                "description", "manufacture"]
        d = dict(zip(keys, rows[0]))
        d.pop("domain", None)
        return d

    def wan_info(self):
        """WAN/policy-route information (wan_list.asp). The number of fields may vary by firmware."""
        rows = self._js_calls(self._page("/html/bbsp/common/wan_list.asp"), "PolicyRouteItem")
        return [{"type": r[1], "wan": r[3], "port": r[5]} for r in rows if len(r) >= 6]

    UPTIME_PAGES = ["/html/ssmp/deviceinfo/deviceinfo.asp", "/html/ssmp/deviceinfo/deviceinfo.cus"]
    uptime_source = ""

    def uptime(self):
        """How long the router has been running (seconds). None if not found.
        (WAN/UPnP uptime is deliberately not used: it belongs to the internet connection, not the router.)"""
        for p in self.UPTIME_PAGES:
            try:
                v = parse_uptime(self._page(p))
            except Exception:
                continue
            if v is not None:
                self.uptime_source = p
                return v
        return None

    def model_label(self):
        try:
            d = self.device_info()
            return f'{d.get("model", "")} fw {d.get("sw_version", "")}'.strip()
        except Exception:
            return ""

    # ---------- traffic counters (UPnP, the ONT does not provide them itself) ----------
    _upnp = None

    def _find_upnp(self):
        import socket
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        ip = self.base.split("//")[1]
        locs = []
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.settimeout(3)
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.connect((ip, 1900))
            sk.bind((probe.getsockname()[0], 0))
            sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(sk.getsockname()[0]))
            probe.close()
            sk.sendto(msg, ("239.255.255.250", 1900))
            while True:
                data, addr = sk.recvfrom(4096)
                m = re.search(r"(?im)^location:\s*(\S+)", data.decode("utf-8", "ignore"))
                if m and addr[0] == ip:
                    locs.append(m.group(1))
                    break
        except Exception:
            pass
        finally:
            sk.close()
        for loc in locs:
            try:
                xml = requests.get(loc, timeout=5).text
                xml = re.sub(r'\sxmlns="[^"]+"', "", xml, count=1)
                for svc in ET.fromstring(xml).iter("service"):
                    st = svc.findtext("serviceType") or ""
                    if "WANCommonInterfaceConfig" in st:
                        from urllib.parse import urljoin
                        return urljoin(loc, svc.findtext("controlURL")), st
            except Exception:
                continue
        raise Exception("UPnP is off (turn it on in the router's UPnP setting) or it provides no traffic counter.")

    def _soap(self, act):
        url, st = self._upnp
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:{act} xmlns:u="{st}"/></s:Body></s:Envelope>')
        r = requests.post(url, data=body, timeout=5, headers={
            "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#{act}"'})
        m = re.search(r"<New\w+>(\d+)</New", r.text)
        if not m:
            raise Exception("Could not understand the UPnP counter response.")
        return int(m.group(1))

    def counters(self):
        if not self._upnp:
            self._upnp = self._find_upnp()
        try:
            return self._soap("GetTotalBytesReceived"), self._soap("GetTotalBytesSent")
        except Exception:
            self._upnp = None
            raise

    # ---------- WiFi (WLAN): naam + password ----------
    # Built from a probe of a real HG-series router (`new stWlan(...)` in WlanBasic.asp, the simplewificfg.asp form).
    # The router masks the password in the page (********), so the old password cannot be read, only a new one can be set.
    # For now only name and password: WiFi on/off and hidden are deliberately disabled on this router (if wrong, the WiFi could disappear).
    WLAN_PAGE = "/html/amp/wlanbasic/WlanBasic.asp"
    WLAN_FORM = "/html/amp/wlanbasic/simplewificfg.asp"
    _STWLAN = re.compile(r'new\s+stWlan\s*\(((?:\s*"(?:[^"\\]|\\.)*"\s*,?)+)\)')

    def _wlan_entries(self):
        r, text = self._fetch(self.WLAN_PAGE)
        if r.status_code != 200 or len(text) < 600:
            raise Exception("The WiFi page was not found on this router (HTTP %s)." % r.status_code)
        out = []
        for m in self._STWLAN.finditer(text):
            f = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))
            dm = re.match(r"InternetGatewayDevice\.LANDevice\.1\.WLANConfiguration\.(\d+)$", f[0]) if len(f) > 9 else None
            if not dm:
                continue
            bt, basic = f[7], f[8]
            if bt == "Basic":
                enc = "wep" if basic == "WEPEncryption" else "none"
            else:
                enc = {"WPA": "psk", "11i": "psk2", "WPAand11i": "psk-mixed"}.get(bt, "psk2")
            num = int(re.sub(r"\D", "", f[1]) or 0)           # ath0..ath3 = 2.4 GHz, ath4.. = 5 GHz
            out.append({"id": dm.group(1), "label": ("5 GHz" if num >= 4 else "2.4 GHz") + (f" #{dm.group(1)}" if dm.group(1) not in ("1", "5") else ""),
                        "ssid": f[3], "key": "", "enc": enc, "hidden": f[4] == "0", "enabled": f[2] == "1",
                        "_domain": f[0], "_adv": f[4]})
        if not out:
            raise ParseError("The WiFi list was not found in this page (run probe_full.py again and share the result).")
        return out

    def get_wlan(self):
        return [{k: v for k, v in w.items() if not k.startswith("_")} for w in self._wlan_entries()]

    def set_wlan(self, id, ssid, key, enc, hidden, enabled):
        cur = next((w for w in self._wlan_entries() if w["id"] == str(id)), None)
        if not cur:
            raise Exception("This WiFi was not found in the router's list.")
        if hidden != cur["hidden"] or enabled != cur["enabled"]:
            raise Exception("On this router only the WiFi name and password can be changed for now (not on/off or hidden).")
        if cur["enc"] in ("none", "wep") and key:
            raise Exception("This WiFi does not use a WPA password (open or WEP). Enable security from the router's own page.")
        if cur["enc"] == "wep":
            raise Exception("This WiFi uses old WEP security, so it cannot be changed from here.")
        if not ssid or len(ssid.encode("utf-8")) > 32:
            raise Exception("WiFi name must be 1 to 32 characters.")
        text, tok = self._form_page(self.WLAN_FORM)
        if text is None or not tok:
            raise Exception("WiFi form token not found. Log out from the router page and try again.")
        data = {"w0.SSID": ssid, "w0.SSIDAdvertisementEnabled": cur["_adv"], "x.X_HW_Token": tok}
        url = ""
        if key:
            data["psk0.PreSharedKey"] = key
            url += f"psk0={cur['_domain']}.PreSharedKey.1&"
        url += f"w0={cur['_domain']}&"
        sent_ok = True
        try:
            r = self.s.post(f"{self.base}/html/amp/wlanbasic/set.cgi?{url}RequestFile=html/amp/wlanbasic/simplewificfg.asp",
                            data=data, timeout=20)
            if r.status_code != 200:
                raise Exception(f"The router did not accept the command (HTTP {r.status_code}).")
            if _is_login_page(r.text):
                raise Exception("The router session had expired, try again.")
        except requests.RequestException:
            sent_ok = False                 # the laptop may lose connection as soon as the WiFi reloads: we check the result afterwards
        import time as _t
        for _ in range(6):
            _t.sleep(3)
            try:
                now = next((w for w in self._wlan_entries() if w["id"] == str(id)), None)
            except Exception:
                continue
            if now and now["ssid"] == ssid and (sent_ok or ssid != cur["ssid"]):
                return                       # the new name is visible (or only the password changed and the command went through)
            if now and sent_ok and not key and now["ssid"] != ssid:
                break
        if not sent_ok or key:
            raise Exception("The command was sent but could not be confirmed by the router (losing connection while the WiFi reloads is normal). "
                            "Reconnect to the WiFi with the new name/password to check.")
        raise Exception("The router did not change the WiFi name. Log out from the router page and try again; if it still fails, run the probe again.")

    # ---------- block (MAC filter): NOT tested on a real router ----------
    MF_PAGE = "/html/bbsp/macfilter/macfilter.asp"

    def _filter_entries(self, text):
        """{MAC: path of that entry in the router}"""
        out = {}
        for m in re.finditer(r"""["'](InternetGatewayDevice\.X_HW_Security\.MacFilter\.\d+)["']([^)]*)\)""", text):
            mac = _MAC_ANY.search(m.group(2))
            if mac:
                out[mac.group(1).replace("-", ":").upper()] = m.group(1)
        return out

    def _form_page(self, path):
        """(page text, token). The token comes from the form's hidden field, otherwise from GetRandCount.asp."""
        r, text = self._fetch(path)
        if r.status_code != 200:
            return None, None
        tag = re.search(r"<input[^>]*hwonttoken[^>]*>", text)
        tok = tag and re.search(r"""value=["'](\w+)["']""", tag.group(0))
        if tok:
            return text, tok.group(1)
        try:       # some firmware has no token in the form, a fresh one must be requested every time
            t = self.s.get(self.base + "/asp/GetRandCount.asp", timeout=6).content.decode("utf-8-sig", "ignore").strip()
            return text, (t if 0 < len(t) < 64 and "<" not in t else None)
        except Exception:
            return text, None

    def _post(self, cgi, data):
        r = self.s.post(f"{self.base}/html/bbsp/macfilter/{cgi}RequestFile=html/bbsp/macfilter/macfilter.asp",
                        data=data, timeout=10)
        if r.status_code != 200:
            raise Exception(f"The router did not accept the command (HTTP {r.status_code}).")
        if _is_login_page(r.text):
            raise Exception("The router session had expired, try again.")

    @staticmethod
    def _mf_state(text):
        """(filter enabled?, mode)  mode '0' = block these (blacklist), '1' = allow only these (whitelist). None if not found."""
        en = re.search(r"""(?:enableFilter|MacFilterRight)\s*=\s*["']?([01])\b""", text or "")
        md = re.search(r"""(?:\bMode|MacFilterPolicy)\s*=\s*["']?([01])\b""", text or "")
        return (en.group(1) == "1" if en else None), (md.group(1) if md else None)

    def set_block(self, mac, block):
        mac = mac.replace("-", ":").upper()
        text, tok = self._form_page(self.MF_PAGE)
        if text is None:
            raise Exception("The MAC filter page did not open. Run Diagnostics and share the report.")
        entries = self._filter_entries(text)
        enabled, mode = self._mf_state(text)
        if block:
            if mode == "1":
                raise Exception("The router's MAC filter is in 'allow only these' (whitelist) mode, so nothing was changed.")
            if mac not in entries:
                if not tok:
                    raise Exception("MAC filter token not found. Run Diagnostics and share the report.")
                self._post("add.cgi?x=InternetGatewayDevice.X_HW_Security.MacFilter&",
                           {"x.SourceMACAddress": mac, "x.X_HW_Token": tok})
                text, tok = self._form_page(self.MF_PAGE)
                if mac not in self._filter_entries(text or ""):
                    raise Exception("The device was not added to the router's list. Run Diagnostics and share the report.")
                enabled, mode = self._mf_state(text)
            if enabled is not True:       # if the filter is off, blocking has no effect: turn it on
                if not tok:
                    raise Exception("Token for enabling the MAC filter not found.")
                self._post("set.cgi?x=InternetGatewayDevice.X_HW_Security&",
                           {"x.MacFilterPolicy": "0", "x.MacFilterRight": "1", "x.X_HW_Token": tok})
                text, _ = self._form_page(self.MF_PAGE)
                if self._mf_state(text)[0] is False:
                    raise Exception("The device was added to the list but the router's MAC filter did not turn on, so blocking will have no effect. "
                                    "You must enable Security > MAC Filter in the router.")
        elif mac in entries:
            if not tok:
                raise Exception("MAC filter token not found. Run Diagnostics and share the report.")
            self._post("del.cgi?", {entries[mac]: "", "x.X_HW_Token": tok})
            text, _ = self._form_page(self.MF_PAGE)
            if mac in self._filter_entries(text or ""):
                raise Exception("The device was not removed from the router's list. Run Diagnostics and share the report.")

    # ---------- restart: NOT tested on a real router ----------
    REBOOT_PAGES = ["/html/ssmp/accoutcfg/ontmngt.asp", "/html/ssmp/reset/reset.asp",
                    "/html/ssmp/devmanage/devmanage.asp", "/html/ssmp/devmanage/e8cdevicemanagement.asp"]

    def reboot(self):
        for p in self.REBOOT_PAGES:
            text, tok = self._form_page(p)
            if not tok or "ResetBoard" not in text:
                continue
            r = self.s.post(self.base + "/html/ssmp/devmanage/set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard"
                            "&RequestFile=" + p.lstrip("/"), data={"x.X_HW_Token": tok}, timeout=15)
            if r.status_code != 200:
                raise Exception(f"The router did not accept the restart (HTTP {r.status_code}).")
            return
        raise Exception("The restart page was not found on this firmware. Log in to the router and share the address of the Restart page.")


# =====================================================================
#  Dispatcher: detects which Huawei family it is and picks the right driver
# =====================================================================
class HuaweiDriver:
    label = "Huawei (HiLink LTE/5G + GPON ONT)"
    can_control = False
    info = ""

    def __init__(self, ip, username, password):
        self.ip, self.user, self.pw = ip.strip(), username, password
        self.inner = None

    def detect(self):
        base = f"http://{self.ip}"
        try:
            r = requests.get(base + "/api/webserver/SesTokInfo", timeout=5)
            if r.status_code == 200 and "TokInfo" in r.text:
                return "hilink"
        except Exception:
            pass
        try:
            r = requests.get(base + "/asp/GetRandCount.asp", timeout=5)
            t = r.content.decode("utf-8-sig", "ignore").strip()
            if r.status_code == 200 and 0 < len(t) < 64 and "<" not in t:
                return "gpon"
        except Exception:
            pass
        try:
            if "huawei" in requests.get(base + "/", timeout=5).text.lower():
                return "other"
        except Exception:
            pass
        return None

    def login(self):
        fam = self.detect()
        if fam == "hilink":
            self.inner = HuaweiHiLinkDriver(self.ip, self.user, self.pw)
        elif fam == "gpon":
            self.inner = HuaweiGponDriver(self.ip, self.user, self.pw)
        elif fam == "other":
            raise Exception("This looks like a newer Huawei WiFi router/mesh (like WS5200/AX3). Its closed API is not supported yet.")
        else:
            raise Exception("No Huawei router found. Check the IP.")
        self.inner.login()
        self.can_control = self.inner.can_control
        self.info = f"Huawei {self.inner.family}"
        if hasattr(self.inner, "model_label"):
            lab = self.inner.model_label()
            if lab:
                self.info += f" ({lab})"

    @property
    def poll_every(self): return getattr(self.inner, "poll_every", 5)

    def devices(self): return self.inner.devices()
    def counters(self): return self.inner.counters()
    def uptime(self): return getattr(self.inner, "uptime", lambda: None)()
    def set_block(self, mac, block): return self.inner.set_block(mac, block)
    def reboot(self): return self.inner.reboot()
    def get_wlan(self): return self.inner.get_wlan()
    def set_wlan(self, *a, **k): return self.inner.set_wlan(*a, **k)
