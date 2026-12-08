"""FULL probe (after login) of a Huawei GPON ONT. Read-only, changes nothing on the router.

Run:   python probe_full.py 192.168.100.1 root your_password
The result is saved in `probe_full_output.txt`. Before sharing it, open the file and check once that
no password/key is left in it (the script masks them itself, but check anyway).
"""
import re
import sys

from huawei import HuaweiGponDriver, _unesc

ip = sys.argv[1] if len(sys.argv) > 1 else input("Router IP: ").strip()
user = sys.argv[2] if len(sys.argv) > 2 else input("Username (usually root/admin): ").strip()
pw = sys.argv[3] if len(sys.argv) > 3 else input("Password: ").strip()

PAGES = [
    # WiFi
    "/html/amp/wlanbasic/WlanBasic.asp", "/html/amp/wlanbasic/simplewificfg.asp",
    "/html/amp/wlanbasic/wlan_basic.asp", "/html/amp/wlanadv/WlanAdvance.asp",
    "/html/amp/wlanmacfilter/wlanmacfilter.asp", "/html/amp/wlandevinfo/wlandevinfo.asp",
    # restart / system
    "/html/ssmp/reset/reset.asp", "/html/ssmp/devmanage/devmanage.asp", "/html/ssmp/restart/restart.asp",
    "/html/ssmp/deviceinfo/deviceinfo.asp",
    # MAC filter (for blocking) + WAN
    "/html/bbsp/macfilter/macfilter.asp", "/html/bbsp/common/wan_list.asp",
]
SECRET = re.compile(r'(?i)(pass\w*|psk|presharedkey|wpakey|wepkey|key|token|secret)(["\'\s:=,\]]+)([^"\'\s,;)]{3,})')

d = HuaweiGponDriver(ip, user, pw)
out = []
try:
    d.login()
    out.append("LOGIN: OK")
except Exception as e:
    out.append(f"LOGIN: FAIL {e}")
    PAGES = []

for p in PAGES:
    try:
        r = d.s.get(d.base + p, timeout=10)
    except Exception as e:
        out.append(f"\n##### {p}\nERROR {e}")
        continue
    out.append(f"\n##### {p}  status={r.status_code} len={len(r.text)}")
    if r.status_code == 200 and len(r.text) > 600:
        text = _unesc(r.content.decode("utf-8", "ignore"))
        text = SECRET.sub(lambda m: m.group(1) + m.group(2) + "****", text)
        out.append(text)

open("probe_full_output.txt", "w", encoding="utf-8").write("\n".join(out))
print("Result saved in probe_full_output.txt.")
print("Before sharing it, open it and check that no password is visible.")
