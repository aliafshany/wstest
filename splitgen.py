#!/usr/bin/env python3
"""splitgen.py - copy Shadowrocket's DIRECT rules into a Windscribe preferences export.

Reads a file made with Windscribe > Preferences > Export Preferences and writes a new file to
import back (Windscribe must be disconnected to import). It changes only:

  guiSettings.splitTunneling      exclusive mode, on; existing apps and routes kept;
                                  adds Iran IPv4 prefixes (GeoIP IR + RIPE IR + ArvanCloud) and the
                                  SR DIRECT names hosted outside Iran (exact hostnames, max 50)
  engineSettings.connectedDnsInfo custom DNS with Split DNS: every SR DIRECT domain, as x and *.x,
                                  goes to the Iranian resolver (default TCI 217.218.127.127),
                                  the same resolver SR uses for those names

Caps come from Windscribe's source: 4096 IP routes, 50 hostnames, 1024 split-DNS names.

Example:
  ./splitgen.py ws-prefs.json --upstream1 https://dns.nextdns.io/<id> -o ws-prefs-split.json
"""
import argparse
import ipaddress
import json
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SR_DB = Path.home() / "Library/Containers/389DADB6-3CA9-48AA-9B44-77A89CB10630/Data/Documents/Databases/default-iran-geoip.db"
MAX_IP, MAX_HOST, MAX_DNS = 4096, 50, 1024
IP, HOST = 0, 1          # SPLIT_TUNNELING_NETWORK_ROUTE_TYPE
EXCLUDE = 0              # SPLIT_TUNNELING_MODE
DNS_CUSTOM = 1           # CONNECTED_DNS_TYPE


def sr_direct_domains(db):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute("select c2value from config_content where c0section='rule' "
                       "and c1name='DOMAIN-SUFFIX' and c3option='DIRECT' order by docid").fetchall()
    con.close()
    out = []
    for (v,) in rows:
        d = v.split("/")[0].strip().strip(".").lower()
        if d and d not in out:
            out.append(d)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prefs", help="JSON exported from Windscribe")
    ap.add_argument("-o", "--output", required=True, help="new JSON to import")
    ap.add_argument("--plan", default=str(HERE / "data/split-plan.json"), help="prefixes + hostnames list")
    ap.add_argument("--sr-db", default=str(SR_DB), help="Shadowrocket compiled config .db")
    ap.add_argument("--dns-server", default="217.218.127.127", help="split-DNS resolver for SR DIRECT names")
    ap.add_argument("--upstream1", help="main DNS while connected (needed if Connected DNS is not Custom yet)")
    ap.add_argument("--no-dns", action="store_true", help="leave Connected DNS untouched")
    a = ap.parse_args()

    prefs = json.load(open(a.prefs))
    plan = json.load(open(a.plan))
    gui = prefs.get("guiSettings")
    eng = prefs.get("engineSettings")
    if not isinstance(gui, dict) or not isinstance(eng, dict):
        sys.exit("not a Windscribe preferences export (no guiSettings/engineSettings)")

    # ---- split tunneling
    st = gui.setdefault("splitTunneling", {})
    old_mode = st.get("settings", {}).get("mode")
    st["settings"] = {"active": True, "mode": EXCLUDE}
    st.setdefault("apps", [])
    routes = st.get("networkRoutes", [])
    names = {r.get("name") for r in routes}
    n_ip = sum(1 for r in routes if r.get("type") == IP)
    n_host = sum(1 for r in routes if r.get("type") == HOST)
    kept = len(routes)
    for p in plan["prefixes"]:
        p = str(ipaddress.ip_network(p))
        if p not in names and n_ip < MAX_IP:
            routes.append({"type": IP, "name": p, "active": True}); names.add(p); n_ip += 1
    skipped_hosts = []
    for h in plan["hostnames"]:
        if h in names:
            continue
        if n_host < MAX_HOST:
            routes.append({"type": HOST, "name": h, "active": True}); names.add(h); n_host += 1
        else:
            skipped_hosts.append(h)
    st["networkRoutes"] = routes

    # ---- split DNS
    dns_note = "Connected DNS untouched"
    if not a.no_dns:
        cd = eng.setdefault("connectedDnsInfo", {})
        up1 = a.upstream1 or (cd.get("upStream1") if cd.get("type") == DNS_CUSTOM else "")
        if not up1:
            sys.exit(f"Connected DNS is type {cd.get('type')} (0 = Auto/ROBERT). Pass --upstream1 "
                     "(main DNS while connected, e.g. https://dns.nextdns.io/<id> or 1.1.1.1), or --no-dns.")
        hosts = []
        for d in sr_direct_domains(a.sr_db):
            for h in (d, "*." + d):
                if h not in hosts:
                    hosts.append(h)
        if len(hosts) > MAX_DNS:
            print(f"warning: {len(hosts)} split-DNS names, Windscribe keeps the first {MAX_DNS}")
            hosts = hosts[:MAX_DNS]
        cd.update({"type": DNS_CUSTOM, "upStream1": up1, "isSplitDns": True,
                   "upStream2": a.dns_server, "hostnames": hosts})
        dns_note = f"Connected DNS: Custom {up1}; Split DNS {len(hosts)} names -> {a.dns_server}"

    json.dump(prefs, open(a.output, "w"), indent=2, ensure_ascii=False)
    print(f"split tunnel: exclusive, on (was mode {old_mode}); {kept} existing routes kept; "
          f"{n_ip} IP routes, {n_host} hostnames")
    if skipped_hosts:
        print(f"hostnames over the {MAX_HOST} cap, left out: {' '.join(skipped_hosts)}")
    print(dns_note)
    print(f"wrote {Path(a.output).resolve()}")


if __name__ == "__main__":
    main()
