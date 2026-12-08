"""Small test to identify a Huawei router. No password needed.

Run:   python probe_huawei.py 192.168.100.1
The result is saved in `probe_output.txt`; share that file.
"""
import sys
import requests

ip = sys.argv[1] if len(sys.argv) > 1 else input("Router IP: ").strip()
base = f"http://{ip}"
lines = []


def out(s=""):
    print(s)
    lines.append(s)


paths = ["/", "/api/webserver/SesTokInfo", "/api/device/basic_information", "/asp/GetRandCount.asp",
         "/html/home.html", "/login.html", "/index.asp", "/html/bbsp/common/GetLanUserDevInfo.asp"]
for p in paths:
    try:
        r = requests.get(base + p, timeout=6, allow_redirects=False)
        body = " ".join(r.text.split())[:300]
        out(f"== {p}\n   status={r.status_code} server={r.headers.get('Server', '-')} type={r.headers.get('Content-Type', '-')}\n   {body}")
    except Exception as e:
        out(f"== {p}\n   ERROR: {e}")

t = "\n".join(lines).lower()
fam = "HiLink (LTE/5G)" if "tokinfo" in t else "GPON ONT" if "getrandcount" in t and "status=200" in t else "unknown"
out(f"\nAndaza: {fam}")
open("probe_output.txt", "w", encoding="utf-8").write("\n".join(lines))
print("\nResult saved in probe_output.txt. Share that file.")
