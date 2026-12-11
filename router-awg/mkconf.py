#!/usr/bin/env python3
"""Turn a Windscribe WireGuard config (from Windscribe's config generator) into the router's wireproxy-awg config:
same keys, AmneziaWG preset (default: the app's Iran preset) and the SOCKS5 port passwall2 uses.
Writes the config to stdout and a summary to stderr."""
import argparse
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wstest  # noqa: E402

AWG_KEYS = ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5")
PORT_NOTES = {443: "no handshake in the 2026-12-10 test", 1194: "no handshake in the 2026-12-10 test",
              53: "worked but slow (5.7 s) in the 2026-12-10 test"}


def parse(text):
    out, sec = {"Interface": {}, "Peer": {}}, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"\[(\w+)\]", line)
        if m:
            sec = m.group(1)
        elif "=" in line and sec in out:
            k, v = line.split("=", 1)
            out[sec][k.strip()] = v.strip()
    return out


def resolve_on_router(host):
    """Resolve through the router: the Mac's Shadowrocket may answer with fake 198.18.x.x addresses."""
    r = subprocess.run(["ssh", "-o", "ConnectTimeout=8", "google", f"nslookup {host} 127.0.0.1"],
                       capture_output=True, text=True, timeout=30)
    for ip in re.findall(r"Address:\s*([0-9.]+)", r.stdout):
        a = ipaddress.IPv4Address(ip)
        if not (a.is_loopback or a in ipaddress.IPv4Network("198.18.0.0/15")):
            return ip
    sys.exit(f"could not resolve {host} on the router")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("conf", help="Windscribe WireGuard .conf file")
    ap.add_argument("--port", type=int, help="override the endpoint UDP port (80, 123, 65142 worked)")
    ap.add_argument("--preset", help="AmneziaWG preset id from the Windscribe app (default: the Iran preset)")
    ap.add_argument("--socks", default="127.0.0.1:25344", help="SOCKS5 listen address passwall2 points at")
    a = ap.parse_args()

    c = parse(Path(a.conf).expanduser().read_text())
    i, p = c["Interface"], c["Peer"]
    for sec, key in (("Interface", "PrivateKey"), ("Interface", "Address"), ("Peer", "PublicKey"), ("Peer", "Endpoint")):
        if key not in c[sec]:
            sys.exit(f"{a.conf}: [{sec}] has no {key}")
    host, _, port = p["Endpoint"].rpartition(":")
    port = a.port or int(port)
    try:
        ip = str(ipaddress.IPv4Address(host))
    except ValueError:
        ip = resolve_on_router(host)
    addr4 = ", ".join(x.strip() for x in i["Address"].split(",") if ":" not in x)
    dns = i.get("DNS", "10.255.255.2").split(",")[0].strip()

    if any(k in i for k in AWG_KEYS):
        awg, src = {k: i[k] for k in AWG_KEYS if k in i}, "from the .conf"
    else:
        _, _, presets = wstest.load_cache()
        pid = a.preset or wstest.default_preset(presets, "IR")
        if pid not in presets:
            sys.exit(f"preset {pid!r} not in the Windscribe app cache; have {', '.join(presets)}")
        awg = {k: presets[pid][k] for k in AWG_KEYS if presets[pid].get(k) not in (None, "")}
        src = f"preset {pid} ({presets[pid].get('title', '')})"

    lines = ["[Interface]", f"PrivateKey = {i['PrivateKey']}", f"Address = {addr4}", f"DNS = {dns}", "MTU = 1280"]
    lines += [f"{k} = {v}" for k, v in awg.items()]
    lines += ["", "[Peer]", f"PublicKey = {p['PublicKey']}"]
    if p.get("PresharedKey"):
        lines.append(f"PresharedKey = {p['PresharedKey']}")
    lines += [f"Endpoint = {ip}:{port}", "PersistentKeepalive = 25", "", "[Socks5]", f"BindAddress = {a.socks}", ""]
    print("\n".join(lines))
    print(f"endpoint {host} -> {ip}:{port}, AmneziaWG {src}", file=sys.stderr)
    if port in PORT_NOTES:
        print(f"WARNING: udp/{port} {PORT_NOTES[port]}; consider --port 80", file=sys.stderr)


if __name__ == "__main__":
    main()
