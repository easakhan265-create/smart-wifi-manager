"""Router drivers. Every driver provides these methods:
    login()                  -> None (raises Exception if wrong)
    devices()                -> [{name, ip, mac, blocked}]
    counters()               -> (rx_bytes, tx_bytes)  # total WAN counter
    set_block(mac, block)    -> None
    set_wifi_password(pw)    -> None
To add a new router, just write a new class and put it in DRIVERS.
"""
import random
import requests

from huawei import HuaweiDriver


class DemoDriver:
    """To view the panel without a real router (fake data)."""
    label = "Demo (fake data, for testing)"

    def __init__(self, ip, username, password):
        self.blocked = set()
        self.rx = 5_000_000_000
        self.tx = 800_000_000
        self.pool = [
            ("Ali's iPhone", "192.168.1.11", "AA:BB:CC:00:00:01"),
            ("Samsung TV", "192.168.1.12", "AA:BB:CC:00:00:02"),
            ("Laptop", "192.168.1.13", "AA:BB:CC:00:00:03"),
            ("Redmi Note", "192.168.1.14", "AA:BB:CC:00:00:04"),
        ]

    def login(self):
        pass

    def devices(self):
        return [{"name": n, "ip": i, "mac": m, "blocked": m in self.blocked}
                for n, i, m in self.pool]

    def counters(self):
        self.rx += random.randint(200_000, 3_000_000) * 5
        self.tx += random.randint(20_000, 400_000) * 5
        return self.rx, self.tx

    def set_block(self, mac, block):
        (self.blocked.add if block else self.blocked.discard)(mac)

    def uptime(self):
        import time as _t
        return int(_t.time() - getattr(self, '_t0', _t.time() - 93784)) if hasattr(self, '_t0') else 93784

    def set_wifi_password(self, pw):
        pass

    # ---- full version methods ----
    def reboot(self):
        self.rx, self.tx = 0, 0

    def get_wlan(self):
        if not hasattr(self, "_wl"):
            self._wl = [
                {"id": "w24", "label": "2.4 GHz", "ssid": "Home-WiFi", "key": "12345678", "enc": "psk2", "hidden": False, "enabled": True},
                {"id": "w5", "label": "5 GHz", "ssid": "Home-WiFi-5G", "key": "12345678", "enc": "psk2", "hidden": False, "enabled": True}]
        return self._wl

    def set_wlan(self, id, ssid, key, enc, hidden, enabled):
        for w in self.get_wlan():
            if w["id"] == id:
                w.update(ssid=ssid, key=key, enc=enc, hidden=hidden, enabled=enabled)


class OpenWrtDriver:
    """OpenWrt router (ubus JSON-RPC). The username is usually 'root'."""
    label = "OpenWrt router"

    def __init__(self, ip, username, password):
        self.url = f"http://{ip}/ubus"
        self.user, self.pw = username, password
        self.sid = "0" * 32
        self.s = requests.Session()

    def _call(self, obj, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": "call",
                "params": [self.sid, obj, method, params or {}]}
        r = self.s.post(self.url, json=body, timeout=8).json()
        if "error" in r:
            raise Exception(f"Router ne error diya: {r['error']}")
        code, *data = r["result"]
        if code != 0:
            raise Exception(f"ubus code {code} (may be an ACL/permission problem)")
        return data[0] if data else {}

    def login(self):
        self.sid = "0" * 32
        res = self._call("session", "login",
                         {"username": self.user, "password": self.pw, "timeout": 3600})
        self.sid = res["ubus_rpc_session"]

    def devices(self):
        leases = self._call("luci-rpc", "getDHCPLeases").get("dhcp_leases", [])
        blocked = self._blocked_macs()
        out = []
        for l in leases:
            mac = l.get("macaddr", "").upper()
            out.append({"name": l.get("hostname") or "(no name)",
                        "ip": l.get("ipaddr", ""), "mac": mac,
                        "blocked": mac in blocked})
        return out

    def counters(self):
        st = self._call("network.interface.wan", "status")
        dev = st.get("l3_device") or st.get("device") or "wan"
        stats = self._call("network.device", "status", {"name": dev}).get("statistics", {})
        return stats.get("rx_bytes", 0), stats.get("tx_bytes", 0)

    # ---- block / unblock: firewall rule (LAN -> WAN, by MAC) ----
    def _firewall_rules(self):
        fw = self._call("uci", "get", {"config": "firewall"}).get("values", {})
        return {k: v for k, v in fw.items() if str(v.get("name", "")).startswith("RP_BLOCK_")}

    def _blocked_macs(self):
        try:
            return {v.get("src_mac", "").upper() for v in self._firewall_rules().values()}
        except Exception:
            return set()

    def _reload(self, init_script):
        self._call("file", "exec", {"command": f"/etc/init.d/{init_script}", "params": ["reload"]})

    def set_block(self, mac, block):
        mac = mac.upper()
        existing = [k for k, v in self._firewall_rules().items()
                    if v.get("src_mac", "").upper() == mac]
        if block and not existing:
            sec = self._call("uci", "add", {"config": "firewall", "type": "rule", "values": {
                "name": "RP_BLOCK_" + mac.replace(":", ""), "src": "lan", "dest": "wan",
                "src_mac": mac, "target": "REJECT"}})["section"]
        elif not block:
            for k in existing:
                self._call("uci", "delete", {"config": "firewall", "section": k})
        self._call("uci", "commit", {"config": "firewall"})
        self._reload("firewall")

    def set_wifi_password(self, pw):
        if len(pw) < 8:
            raise Exception("WiFi password must be at least 8 characters")
        wl = self._call("uci", "get", {"config": "wireless"}).get("values", {})
        for k, v in wl.items():
            if v.get(".type") == "wifi-iface" and v.get("mode", "ap") == "ap":
                self._call("uci", "set", {"config": "wireless", "section": k,
                                          "values": {"key": pw}})
        self._call("uci", "commit", {"config": "wireless"})
        self._call("file", "exec", {"command": "/sbin/wifi", "params": ["reload"]})


    # ---- full version methods ----
    def reboot(self):
        self._call("system", "reboot")

    def get_wlan(self):
        wl = self._call("uci", "get", {"config": "wireless"}).get("values", {})
        out = []
        for k, v in wl.items():
            if v.get(".type") != "wifi-iface" or v.get("mode", "ap") != "ap":
                continue
            radio = wl.get(v.get("device", ""), {})
            band = radio.get("band")
            if not band:
                ch = str(radio.get("channel", ""))
                band = "5g" if ch.isdigit() and int(ch) > 14 else "2g"
            label = {"2g": "2.4 GHz", "5g": "5 GHz", "6g": "6 GHz"}.get(band, v.get("device", k))
            out.append({"id": k, "label": label, "ssid": v.get("ssid", ""), "key": v.get("key", ""),
                        "enc": v.get("encryption", "none"), "hidden": v.get("hidden") == "1",
                        "enabled": v.get("disabled") != "1"})
        return out

    def set_wlan(self, id, ssid, key, enc, hidden, enabled):
        vals = {"ssid": ssid, "encryption": enc, "hidden": "1" if hidden else "0",
                "disabled": "0" if enabled else "1"}
        if enc != "none":
            vals["key"] = key
        self._call("uci", "set", {"config": "wireless", "section": id, "values": vals})
        self._call("uci", "commit", {"config": "wireless"})
        self._call("file", "exec", {"command": "/sbin/wifi", "params": ["reload"]})


class AutoDriver:
    """For any router: just IP + username/password.

    - Identifies the router (full control if it is OpenWrt).
    - Device list: via LAN scan (ping + ARP), works on any router.
    - Speed/data: via UPnP (if UPnP is on in the router).
    - Block / WiFi password: only on routers that have a driver.
    """
    label = "Auto (any router, just enter the IP)"
    VENDORS = ["tp-link", "tplink", "huawei", "zte", "d-link", "tenda", "netgear",
               "mikrotik", "asus", "ptcl", "nayatel", "stormfiber", "fiberhome",
               "xiaomi", "mercusys", "ubiquiti", "linksys", "dlink", "totolink"]

    def __init__(self, ip, username, password):
        self.ip, self.user, self.pw = ip.strip(), username, password
        self.inner = None
        self.vendor = "Unknown"
        self.can_control = False
        self._scan_cache = (0, [])
        self._upnp = None
        self.blocked = set()
        self.fallback = False   # if the inner driver fails, use LAN scan/UPnP

    # ---------- pehchan ----------
    def login(self):
        try:
            r = requests.get(f"http://{self.ip}/", timeout=5, auth=None)
        except Exception:
            raise Exception("Could not reach the router. Check the IP and make sure you are on the same WiFi/LAN.")
        text = (r.headers.get("Server", "") + " " + r.text[:4000]).lower()
        found = [v for v in self.VENDORS if v in text]
        if found:
            self.vendor = found[0].upper()
        # try OpenWrt (full control)
        try:
            o = OpenWrtDriver(self.ip, self.user, self.pw)
            o.login()
            self.inner, self.vendor, self.can_control = o, "OpenWrt", True
            return
        except Exception:
            pass
        # Huawei (HiLink LTE/5G or GPON ONT)
        h = HuaweiDriver(self.ip, self.user, self.pw)
        fam = h.detect()
        if fam in ("hilink", "gpon"):
            h.login()   # if the password is wrong, show the error straight to the user
            self.inner, self.vendor, self.can_control = h, h.info, h.can_control
            self.fallback = True
            return
        if fam == "other":
            self.vendor = "HUAWEI (new WiFi/mesh model, no driver)"
        # Other routers: at least verify the username/password (HTTP Basic ones)
        if r.status_code == 401:
            r2 = requests.get(f"http://{self.ip}/", timeout=5, auth=(self.user, self.pw))
            if r2.status_code == 401:
                raise Exception("Wrong username or password.")
            text = (r2.headers.get("Server", "") + " " + r2.text[:4000]).lower()
            found = [v for v in self.VENDORS if v in text]
            if found:
                self.vendor = found[0].upper()

    @property
    def poll_every(self):
        return getattr(self.inner, "poll_every", 5)

    @property
    def info(self):
        if self.can_control:
            return f"Router: {self.vendor} (control possible)"
        return (f"Router: {self.vendor}. Devices and speed can be shown, but the driver for "
                f"blocking / changing WLAN is not complete for this router.")

    # ---------- devices (LAN scan) ----------
    def devices(self):
        if self.inner:
            try:
                return self.inner.devices()
            except Exception as e:
                if not self.fallback or isinstance(e, requests.RequestException):
                    raise
                if getattr(self, "_fb_msg", None) != str(e):
                    self._fb_msg = str(e)
                    try:
                        import trace
                        trace.error("Could not read the router's list, using LAN scan: " + str(e)[:300])
                    except Exception:
                        pass
        import time
        t, cached = self._scan_cache
        if time.time() - t < 15:
            return cached
        found = self._scan()
        self._scan_cache = (time.time(), found)
        return found

    def _scan(self):
        import platform, re, socket, subprocess
        from concurrent.futures import ThreadPoolExecutor
        base = ".".join(self.ip.split(".")[:3])
        win = platform.system() == "Windows"

        def ping(i):
            ip = f"{base}.{i}"
            cmd = ["ping", "-n", "1", "-w", "800", ip] if win else ["ping", "-c", "1", "-W", "1", ip]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        with ThreadPoolExecutor(64) as ex:
            list(ex.map(ping, range(1, 255)))
        try:
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10).stdout
        except Exception:
            out = ""
        rows = re.findall(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", out)
        devs = {}
        for ip, mac in rows:
            mac = mac.replace("-", ":").upper()
            if not ip.startswith(base + ".") or mac.startswith(("FF:FF", "01:00:5E")) or ip.endswith(".255"):
                continue
            devs[ip] = mac

        def name(ip):
            try:
                socket.setdefaulttimeout(1.5)
                return socket.gethostbyaddr(ip)[0]
            except Exception:
                return "(no name)"

        with ThreadPoolExecutor(32) as ex:
            names = dict(zip(devs, ex.map(name, devs)))
        return [{"name": ip == self.ip and "Router" or names[ip], "ip": ip, "mac": mac,
                 "blocked": False} for ip, mac in sorted(devs.items(), key=lambda x: int(x[0].split(".")[-1]))]

    def uptime(self):
        return getattr(self.inner, "uptime", lambda: None)() if self.inner else None

    # ---------- speed (UPnP) ----------
    def counters(self):
        if self.inner:
            try:
                return self.inner.counters()
            except Exception:
                if not self.fallback:
                    raise
        return self._upnp_counters()

    def _find_upnp(self):
        import socket
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(msg, ("239.255.255.250", 1900))
        loc = None
        try:
            while True:
                data, addr = s.recvfrom(4096)
                for line in data.decode(errors="ignore").splitlines():
                    if line.lower().startswith("location:"):
                        loc = line.split(":", 1)[1].strip()
                if loc and addr[0] == self.ip.split(":")[0]:
                    break
        except Exception:
            pass
        if not loc:
            raise Exception("UPnP is off")
        import xml.etree.ElementTree as ET
        from urllib.parse import urljoin
        root = ET.fromstring(requests.get(loc, timeout=5).content)
        for svc in root.iter():
            if svc.tag.endswith("service"):
                kids = {k.tag.split("}")[-1]: (k.text or "") for k in svc}
                if "WANCommonInterfaceConfig" in kids.get("serviceType", ""):
                    return urljoin(loc, kids["controlURL"]), kids["serviceType"]
        raise Exception("No traffic counter in UPnP")

    def _upnp_counters(self):
        import re
        if not self._upnp:
            self._upnp = self._find_upnp()
        url, st = self._upnp

        def get(action, tag):
            body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:{action} xmlns:u="{st}"/></s:Body></s:Envelope>')
            r = requests.post(url, data=body, timeout=5, headers={
                "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#{action}"'})
            return int(re.search(rf"<{tag}>(\d+)</{tag}>", r.text).group(1))

        return (get("GetTotalBytesReceived", "NewTotalBytesReceived"),
                get("GetTotalBytesSent", "NewTotalBytesSent"))

    # ---------- control ----------
    def set_block(self, mac, block):
        if not self.inner:
            raise Exception(f"{self.vendor} router has no block driver yet. Tell us the router model.")
        return self.inner.set_block(mac, block)

    def set_wifi_password(self, pw):
        if not self.inner:
            raise Exception(f"{self.vendor} router has no password-change driver yet. Tell us the router model.")
        return self.inner.set_wifi_password(pw)

    # ---- full version methods ----
    def reboot(self):
        if not self.inner:
            raise Exception(f"{self.vendor} router has no restart driver yet. Tell us the router model.")
        return self.inner.reboot()

    def get_wlan(self):
        if not self.inner:
            raise Exception(f"{self.vendor} router has no WLAN settings driver yet. Tell us the router model.")
        return self.inner.get_wlan()

    def set_wlan(self, *a, **k):
        if not self.inner:
            raise Exception(f"{self.vendor} router has no WLAN settings driver yet.")
        return self.inner.set_wlan(*a, **k)


DRIVERS = {"auto": AutoDriver, "huawei": HuaweiDriver, "openwrt": OpenWrtDriver, "demo": DemoDriver}
