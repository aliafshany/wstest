#!/usr/bin/env python3
"""wstest.py - find which Windscribe protocols, ports and servers work from this network right now.

One file, Python 3.8+ standard library only. macOS, with the Windscribe app installed and logged in.

Run it with no arguments for a menu:

  python3 wstest.py

Or call a command directly:

  wstest.py scan                         real WireGuard handshake to every server x port (~30 s, VPN off)
  wstest.py scan --filter 'Germany|Turkey' --ports 443,1194 --preset plain
  wstest.py ike                          IKEv2 IKE_SA_INIT to every server on UDP 500 and 4500 (~30 s)
  wstest.py ike --auth                   ... then IKE_AUTH without a password: does the server's large
                                         certificate reply make it back?
  wstest.py quick                        connect with every protocol:port on the Best Location
  wstest.py sweep --combo stealth:443    one datacenter per city with stealth:443
  wstest.py full --top 2                 quick, then the 2 best combos on every city
  wstest.py report results/<file>.csv    print an earlier result
  wstest.py selftest                     check the built-in crypto against published test vectors
"""
import argparse
import base64
import collections
import csv
import datetime
import hashlib
import hmac
import json
import os
import plistlib
import random
import re
import select
import shlex
import signal
import socket
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path

CLI = os.environ.get("WINDSCRIBE_CLI", "/Applications/Windscribe.app/Contents/MacOS/windscribe-cli")
CURL = "/usr/bin/curl"
PLIST = Path.home() / "Library/Preferences/com.windscribe.Windscribe2.plist"
WG_CONF = Path.home() / ".config/wstest/wg.conf"
RESULTS = Path(__file__).resolve().parent / "results"
PROTOCOLS = ["wireguard", "ikev2", "udp", "tcp", "stealth", "wstunnel"]
DEFAULT_URL = "https://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=5000000"
FIELDS = ["time", "phase", "tag", "region", "city", "nickname", "protocol", "port", "verdict",
          "connect_s", "url_ok", "latency_ms", "speed_mbps", "interference", "actual_protocol",
          "vpn_ip", "note"]
SCAN_FIELDS = ["time", "preset", "region", "city", "nickname", "host", "ip", "port", "reply", "rtt_ms"]
IKE_FIELDS = ["time", "mode", "region", "city", "nickname", "host", "ip", "port", "reply", "rtt_ms",
              "auth", "auth_rtt_ms", "auth_bytes", "proposal", "note"]
RANK = {"OK": 0, "PARTIAL": 1, "NO-NET": 2, "FALLBACK": 3, "TIMEOUT": 4, "FAIL": 5}
TAG_RE = re.compile(r"\s*\((Pro|Disabled|10 Gbps)\)\s*$")
SEC_PER_TEST = 15


# ---------------------------------------------------------------- windscribe-cli helpers

def cli(*args, timeout=30):
    """Run windscribe-cli. Returns (returncode or None on timeout, combined output)."""
    try:
        p = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        return None, out.decode(errors="replace") if isinstance(out, bytes) else out


def cli_connect(args, timeout):
    """Like cli(), but shows a live 'connecting Ns' counter on a terminal while it waits."""
    tty = sys.stdout.isatty()
    p = subprocess.Popen([CLI, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    t0 = time.monotonic()
    shown = ""
    try:
        while True:
            left = timeout - (time.monotonic() - t0)
            if left <= 0:
                p.kill()
                out, _ = p.communicate()
                return None, out or ""
            try:
                out, _ = p.communicate(timeout=min(1, left))
                return p.returncode, out or ""
            except subprocess.TimeoutExpired:
                if tty:
                    msg = f"connecting {int(time.monotonic() - t0)}s"
                    print("\b" * len(shown) + msg, end="", flush=True)
                    shown = msg
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        if shown:
            print("\b" * len(shown) + " " * len(shown) + "\b" * len(shown), end="", flush=True)


def status():
    _, out = cli("status", timeout=15)
    d = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return d


def get_locations():
    """Returns (best_nickname, [rows]). Rows: region, city, nickname, pro, disabled."""
    _, out = cli("locations", timeout=30)
    best, rows = None, []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        tags = set()
        while True:
            m = TAG_RE.search(line)
            if not m:
                break
            tags.add(m.group(1))
            line = line[:m.start()]
        parts = line.split(" - ", 2)
        if parts[0] == "Best Location" and len(parts) == 2:
            best = parts[1]
            continue
        if len(parts) != 3:
            continue
        rows.append({"region": parts[0], "city": parts[1], "nickname": parts[2],
                     "pro": "Pro" in tags, "disabled": "Disabled" in tags})
    return best, rows


def get_combos(only):
    combos = []
    for proto in PROTOCOLS:
        _, out = cli("ports", proto, timeout=15)
        combos += [(proto, int(p)) for p in re.findall(r"\b\d+\b", out)]
    if only:
        want = [x.strip().lower() for x in only.split(",") if x.strip()]
        combos = [(p, n) for p, n in combos if p in want or f"{p}:{n}" in want]
    return combos


def parse_combo_list(text):
    out = []
    for item in text.split(","):
        item = item.strip().lower()
        if not item:
            continue
        proto, _, port = item.partition(":")
        if proto not in PROTOCOLS or not port.isdigit():
            sys.exit(f"bad combo '{item}': use protocol:port, protocol one of {', '.join(PROTOCOLS)}")
        out.append((proto, int(port)))
    return out


def parse_ports(text):
    try:
        return [int(x) for x in text.split(",") if x.strip()]
    except ValueError:
        sys.exit(f"bad port list '{text}': use numbers separated by commas, e.g. 443,1194")


def norm_proto(name):
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    if n.startswith("openvpn"):
        n = n[len("openvpn"):]
    return "wireguard" if n == "amneziawg" else n


def wait_disconnected(limit=15):
    if status().get("Connection", "").startswith("Disconnected"):
        return True
    cli("disconnect", timeout=20)
    for _ in range(limit):
        if status().get("Connection", "").startswith("Disconnected"):
            return True
        time.sleep(1)
    return False


# ---------------------------------------------------------------- URL test

def curl(url, fmt, max_time):
    try:
        p = subprocess.run([CURL, "-s", "-o", "/dev/null", "--max-time", str(max_time), "-w", fmt, url],
                           capture_output=True, text=True, timeout=max_time + 5)
        return p.stdout.split()
    except subprocess.TimeoutExpired:
        return []


def url_test(url):
    oks, times = 0, []
    for i in range(3):
        if i == 2 and oks == 0:
            break                       # first two failed: call it NO-NET, skip the third
        r = curl(url, "%{http_code} %{time_total}", 5)
        if len(r) == 2 and r[0].isdigit():
            code = int(r[0])
            good = code == 204 if url == DEFAULT_URL else 200 <= code < 400
            if good:
                oks += 1
                times.append(float(r[1]))
    lat = str(int(statistics.median(times) * 1000)) if times else ""
    return oks, lat


def speed_test():
    r = curl(SPEED_URL, "%{http_code} %{speed_download}", 10)
    if len(r) == 2 and r[0] == "200":
        return f"{float(r[1]) * 8 / 1e6:.1f}"
    return ""


# ---------------------------------------------------------------- one connect test

def run_test(loc, proto, port, args, phase):
    row = dict.fromkeys(FIELDS, "")
    row.update(time=datetime.datetime.now().isoformat(timespec="seconds"), phase=phase, tag=args.tag,
               region=loc["region"], city=loc["city"], nickname=loc["nickname"],
               protocol=proto, port=port)
    notes = []
    if not wait_disconnected():
        notes.append("disconnect slow")

    t0 = time.monotonic()
    rc, out = cli_connect(["connect", loc["nickname"], f"{proto}:{port}"], args.connect_timeout)
    row["connect_s"] = f"{time.monotonic() - t0:.1f}"
    if rc is None:
        row["verdict"] = "TIMEOUT"
        cli("disconnect", timeout=20)
        row["note"] = "; ".join(notes)
        return row
    if rc != 0:
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        notes.append((lines[-1] if lines else f"exit {rc}")[:120])
        row["verdict"] = "FAIL"
        row["note"] = "; ".join(notes)
        return row

    st, conn = {}, ""
    for _ in range(8):
        st = status()
        conn = st.get("Connection", "")
        if "checking the connection" not in conn:
            break
        time.sleep(1)
    if not conn.startswith("Connected"):
        row["verdict"] = "FAIL"
        notes.append(conn[:120] or "not connected")
        row["note"] = "; ".join(notes)
        return row

    row["interference"] = "yes" if "network interference detected" in conn else ""
    actual = st.get("Protocol", "")
    row["actual_protocol"] = actual
    row["vpn_ip"] = st.get("IP", "").replace(" (VPN)", "")
    aname, _, aport = actual.rpartition(":")
    if norm_proto(aname) != proto or aport != str(port):
        row["verdict"] = "FALLBACK"
        notes.append(f"got {actual or 'unknown'}")
        row["note"] = "; ".join(notes)
        return row

    oks, lat = url_test(args.url)
    row["url_ok"] = f"{oks}/3"
    row["latency_ms"] = lat
    if oks and not args.no_speed:
        row["speed_mbps"] = speed_test()
    row["verdict"] = "OK" if oks == 3 else ("PARTIAL" if oks else "NO-NET")
    row["note"] = "; ".join(notes)
    return row


# ---------------------------------------------------------------- tables

def sort_key(r):
    lat = int(r["latency_ms"]) if str(r.get("latency_ms", "")).isdigit() else 10**9
    return (RANK.get(r["verdict"], 9), lat)


def print_table(rows):
    rows = sorted(rows, key=sort_key)
    hdr = f"{'VERDICT':<9}{'PROTO:PORT':<17}{'LOCATION':<22}{'CITY':<18}{'LAT ms':>7}{'Mbit/s':>8}{'CONN s':>8}  NOTE"
    print("\n" + hdr)
    print("-" * len(hdr))
    for r in rows:
        print(f"{r['verdict']:<9}{(r['protocol'] + ':' + str(r['port'])):<17}{r['nickname'][:21]:<22}"
              f"{r['city'][:17]:<18}{r['latency_ms'] or '-':>7}{r['speed_mbps'] or '-':>8}"
              f"{r['connect_s'] or '-':>8}  {r['note']}")
    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print("\n" + "  ".join(f"{k} {counts[k]}" for k in sorted(counts, key=lambda k: RANK.get(k, 9))))
    ok = [r for r in rows if r["verdict"] == "OK"][:5]
    if ok:
        print("Working now: " + ", ".join(
            f"{r['protocol']}:{r['port']} @ {r['nickname']} {r['latency_ms']} ms" for r in ok))
    else:
        print("Working now: none")


def ms_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 10**9


def auth_ok(row):
    """The server's IKE_AUTH answer came back whole (EAP challenge, error notify, or undecrypted)."""
    a = row.get("auth") or ""
    return a in ("eap", "ok", "reply") or re.fullmatch(r"n[\d+]+", a) is not None


def print_probe_summary(rows, proto, top=15):
    """Summary of a WireGuard (`scan`) or IKEv2 (`ike`) probe CSV."""
    short = "wg" if proto == "wireguard" else "ike"
    deep = any(x.get("mode") == "auth" for x in rows)
    n_servers = len({x["ip"] for x in rows})
    ports = list(dict.fromkeys(str(x["port"]) for x in rows))
    print(f"\n{'Port':<14}{'replied':>9}" + (f"{'IKE_AUTH':>10}" if deep else "") + "   best")
    for p in ports:
        got = [x for x in rows if str(x["port"]) == p and x["reply"]]
        line = f"  {short + ':' + p:<12}{len(got):>4}/{n_servers:<4}"
        if deep:
            line += f"{sum(1 for x in got if auth_ok(x)):>8}  "
        best = min((ms_int(x["rtt_ms"]) for x in got), default=None)
        print(line + (f"   {best} ms" if best is not None else ""))

    ok = [x for x in rows if x["reply"]]
    if proto == "ikev2" and ok:
        kinds = collections.Counter(x["reply"] for x in ok)
        print("\nIKE_SA_INIT answers: " + ", ".join(f"{k} {v}" for k, v in kinds.most_common()))
        if deep:
            auths = collections.Counter(x["auth"] or "-" for x in ok)
            print("IKE_AUTH answers:    " + ", ".join(f"{k} {v}" for k, v in auths.most_common()))
    ok.sort(key=lambda x: (0 if not deep or auth_ok(x) else 1, ms_int(x["rtt_ms"])))
    locs = {(x["region"], x["city"], x["nickname"]) for x in ok}
    print(f"\n{len(ok)} of {len(rows)} probes answered, {len(locs)} locations reachable.")
    if deep:
        full = sum(1 for x in ok if auth_ok(x))
        part = sum(1 for x in ok if (x.get("auth") or "").startswith("frag"))
        print(f"{full} got the whole IKE_AUTH reply back, {part} only part of it (fragments lost).")
    if not ok:
        return
    print(f"\nFastest {min(top, len(ok))}:")
    seen = set()
    for x in ok:
        k = (x["nickname"], str(x["port"]))
        if k in seen:
            continue
        seen.add(k)
        extra = f"  auth {x['auth'] or '-'}" + (f" {x['auth_rtt_ms']} ms" if x.get("auth_rtt_ms") else "") if deep else ""
        print(f"  {x['rtt_ms']:>5} ms  {proto}:{x['port']:<6} {x['region']} - {x['city']} - {x['nickname']} "
              f"({x['host']}){extra}")
        if len(seen) >= top:
            break
    if proto == "wireguard":
        b = ok[0]
        print(f"\nConnect: windscribe-cli connect \"{b['nickname']}\" wireguard:{b['port']}")
        return
    on500 = [x for x in ok if str(x["port"]) == "500" and (not deep or auth_ok(x))]
    if on500:
        print(f"\nConnect: windscribe-cli connect \"{on500[0]['nickname']}\" ikev2:500")
    else:
        print("\nNo server passed on UDP 500. The app's IKEv2 starts on 500, so expect it to fail here.")


# ---------------------------------------------------------------- connect-test runner

class Runner:
    def __init__(self, args, name):
        self.args = args
        self.rows = []
        out = Path(args.out).expanduser()
        self.path = out / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{name}.csv"
        self.f = None
        self.writer = None
        self.restore = None

    def open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.f = open(self.path, "w", newline="")
        self.writer = csv.DictWriter(self.f, fieldnames=FIELDS)
        self.writer.writeheader()
        self.f.flush()
        print(f"CSV: {self.path}")

    def remember_state(self):
        st = status()
        conn, proto = st.get("Connection", ""), st.get("Protocol", "")
        if conn.startswith("Connected to") and ":" in proto:
            nick = re.sub(r"\s*\(.*\)\s*$", "", conn[len("Connected to"):]).strip()
            nick = nick.rsplit(" - ", 1)[-1]
            name, _, port = proto.rpartition(":")
            self.restore = (nick, f"{norm_proto(name)}:{port}")
            print(f"Current connection {nick} {self.restore[1]} will be restored at the end.")

    def run(self, tests, phase):
        n = len(tests)
        for i, (loc, proto, port) in enumerate(tests, 1):
            print(f"[{i}/{n}] {proto}:{port} @ {loc['nickname']} ({loc['city']}) ... ", end="", flush=True)
            r = run_test(loc, proto, port, self.args, phase)
            self.rows.append(r)
            self.writer.writerow(r)
            self.f.flush()
            extra = f"  {r['latency_ms']} ms" if r["latency_ms"] else ""
            extra += f"  {r['speed_mbps']} Mbit/s" if r["speed_mbps"] else ""
            note = f"  [{r['note']}]" if r["note"] else ""
            print(f"{r['verdict']}{extra}  (connect {r['connect_s']} s){note}")
        return self.rows

    def finish(self):
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if self.f:
            self.f.close()
        if self.restore and not self.args.no_restore:
            nick, combo = self.restore
            print(f"\nRestoring {nick} {combo} ...", flush=True)
            rc, out = cli("connect", nick, combo, timeout=60)
            print("restored" if rc == 0 else f"restore failed: {out.strip()[-120:]}")
        elif self.writer and not self.args.no_restore:
            cli("disconnect", timeout=20)
        if self.rows:
            print_table(self.rows)
        if self.f:
            print(f"\nCSV: {self.path}")


def estimate(n):
    m = n * SEC_PER_TEST / 60
    return f"{n} tests, roughly {m:.0f}-{m * 2:.0f} min (failures take longer)"


def pick_locations(rows, scope, flt):
    rows = [r for r in rows if not r["disabled"]]
    if flt:
        rx = re.compile(flt, re.I)
        rows = [r for r in rows if rx.search(f"{r['region']} - {r['city']} - {r['nickname']}")]
    if scope == "all":
        return rows
    seen, out = set(), []
    for r in rows:
        key = r["region"] if scope == "region" else (r["region"], r["city"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def find_location(rows, nick):
    for r in rows:
        if r["nickname"].lower() == nick.lower():
            return r
    for r in rows:  # allow a city name too
        if r["city"].lower() == nick.lower() and not r["disabled"]:
            return r
    sys.exit(f"location '{nick}' not found in 'windscribe-cli locations'")


def quick_tests(args, rows):
    best, locs = rows
    nick = args.location or best
    if not nick:
        sys.exit("no --location given and no Best Location line found")
    loc = find_location(locs, nick)
    return [(loc, p, n) for p, n in get_combos(args.only)]


def sweep_tests(combos, args, locs):
    targets = pick_locations(locs, args.scope, args.filter)
    return [(loc, p, n) for p, n in combos for loc in targets]


def show_dry(tests):
    for loc, p, n in tests:
        print(f"  {p}:{n:<6} @ {loc['nickname']} ({loc['region']} - {loc['city']})")
    print(estimate(len(tests)))


def execute(args, name, phases):
    """phases: list of (phase_name, callable(runner) -> tests)."""
    r = Runner(args, name)

    def on_term(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_term)
    try:
        r.remember_state()
        r.open()
        for phase, make in phases:
            tests = make(r)
            if tests is None:
                break
            print(f"\n== {phase}: {estimate(len(tests))}")
            r.run(tests, phase)
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        r.finish()


# ---------------------------------------------------------------- X25519 (RFC 7748)

_P = 2 ** 255 - 19
_BASE = (9).to_bytes(32, "little")


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        if swap ^ kt:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a % _P, b * b % _P
        e = aa - bb
        c, d = x3 + z3, x3 - z3
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def pubkey(priv):
    return x25519(priv, _BASE)


# ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)

_M = 0xFFFFFFFF


def _block(key_words, counter, nonce_words):
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *key_words, counter, *nonce_words]
    w = st[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & _M; x = w[d] ^ w[a]; w[d] = ((x << 16) | (x >> 16)) & _M
            w[c] = (w[c] + w[d]) & _M; x = w[b] ^ w[c]; w[b] = ((x << 12) | (x >> 20)) & _M
            w[a] = (w[a] + w[b]) & _M; x = w[d] ^ w[a]; w[d] = ((x << 8) | (x >> 24)) & _M
            w[c] = (w[c] + w[d]) & _M; x = w[b] ^ w[c]; w[b] = ((x << 7) | (x >> 25)) & _M
    return struct.pack("<16L", *((x + y) & _M for x, y in zip(w, st)))


def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _chacha_xor(kw, nw, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _block(kw, 1 + i // 64, nw)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


def _chacha_tag(kw, nw, aad, ct):
    otk = _block(kw, 0, nw)[:32]
    pad = lambda b: b"\x00" * (-len(b) % 16)
    return _poly1305(otk, aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct)))


def chacha_seal(key, nonce, plain, aad):
    kw, nw = struct.unpack("<8L", key), struct.unpack("<3L", nonce)
    ct = _chacha_xor(kw, nw, plain)
    return ct + _chacha_tag(kw, nw, aad, ct)


def chacha_open(key, nonce, data, aad):
    kw, nw = struct.unpack("<8L", key), struct.unpack("<3L", nonce)
    ct, tag = data[:-16], data[-16:]
    if not hmac.compare_digest(_chacha_tag(kw, nw, aad, ct), tag):
        return None
    return _chacha_xor(kw, nw, ct)


# ---------------------------------------------------------------- AES (FIPS-197) and GCM (SP 800-38D)

def _aes_tables():
    exp, log = [0] * 255, [0] * 256
    x = 1
    for i in range(255):                    # powers of the generator 3 in GF(2^8)
        exp[i], log[x] = x, i
        x ^= ((x << 1) ^ 0x11B) if x & 0x80 else x << 1
    sbox = []
    for a in range(256):
        b = s = exp[-log[a] % 255] if a else 0
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        sbox.append(s ^ 0x63)
    xt = lambda v: ((v << 1) ^ 0x11B) if v & 0x80 else v << 1
    t0 = [(xt(s) << 24) | (s << 16) | (s << 8) | (xt(s) ^ s) for s in sbox]
    rot = lambda t, n: ((t >> n) | (t << (32 - n))) & _M
    return sbox, t0, [rot(t, 8) for t in t0], [rot(t, 16) for t in t0], [rot(t, 24) for t in t0]


_S, _T0, _T1, _T2, _T3 = _aes_tables()


def _subword(t):
    return (_S[t >> 24] << 24) | (_S[(t >> 16) & 255] << 16) | (_S[(t >> 8) & 255] << 8) | _S[t & 255]


class AES:
    """AES-128/192/256, encryption direction only (all that CTR, GCM and CBC-encrypt need)."""

    def __init__(self, key):
        nk = len(key) // 4
        self.nr = nk + 6
        w = list(struct.unpack(f">{nk}L", key))
        rcon = 1
        for i in range(nk, 4 * (self.nr + 1)):
            t = w[-1]
            if i % nk == 0:
                t = _subword(((t << 8) & _M) | (t >> 24)) ^ (rcon << 24)
                rcon = ((rcon << 1) ^ 0x11B) if rcon & 0x80 else rcon << 1
            elif nk > 6 and i % nk == 4:
                t = _subword(t)
            w.append(w[i - nk] ^ t)
        self.rk = w

    def block(self, data):
        rk, S, T0, T1, T2, T3 = self.rk, _S, _T0, _T1, _T2, _T3
        s0, s1, s2, s3 = (x ^ k for x, k in zip(struct.unpack(">4L", data), rk))
        for k in range(4, 4 * self.nr, 4):
            s0, s1, s2, s3 = (
                T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ rk[k],
                T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ rk[k + 1],
                T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ rk[k + 2],
                T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ rk[k + 3])
        k = 4 * self.nr
        return struct.pack(">4L", *(
            ((S[a >> 24] << 24) | (S[(b >> 16) & 255] << 16) | (S[(c >> 8) & 255] << 8) | S[d & 255]) ^ rk[k + i]
            for i, (a, b, c, d) in enumerate(((s0, s1, s2, s3), (s1, s2, s3, s0), (s2, s3, s0, s1), (s3, s0, s1, s2)))))


def cbc_encrypt(key, iv, plain):
    aes, out, prev = AES(key), b"", iv
    for i in range(0, len(plain), 16):
        prev = aes.block(bytes(a ^ b for a, b in zip(plain[i:i + 16], prev)))
        out += prev
    return out


_GCM_R = 0xE1 << 120


def _gmul(x, h):
    z = 0
    for i in range(127, -1, -1):
        if (h >> i) & 1:
            z ^= x
        x = (x >> 1) ^ _GCM_R if x & 1 else x >> 1
    return z


def _gcm(key, nonce, data, aad, encrypt):
    aes = AES(key)
    h = int.from_bytes(aes.block(bytes(16)), "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = aes.block(nonce + struct.pack(">L", 2 + i // 16))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    ct = bytes(out) if encrypt else data
    x = 0
    for buf in (aad, ct):
        for i in range(0, len(buf), 16):
            x = _gmul(x ^ int.from_bytes(buf[i:i + 16].ljust(16, b"\0"), "big"), h)
    x = _gmul(x ^ ((len(aad) * 8) << 64 | len(ct) * 8), h)
    tag = (int.from_bytes(aes.block(nonce + b"\0\0\0\1"), "big") ^ x).to_bytes(16, "big")
    return bytes(out), tag


def gcm_seal(key, nonce, plain, aad):
    ct, tag = _gcm(key, nonce, plain, aad, True)
    return ct + tag


def gcm_open(key, nonce, data, aad):
    plain, tag = _gcm(key, nonce, data[:-16], aad, False)
    return plain if hmac.compare_digest(tag, data[-16:]) else None


# ---------------------------------------------------------------- Diffie-Hellman for IKEv2

# RFC 5903 NIST curves y^2 = x^3 - 3x + b: field prime, b, uncompressed generator (from openssl ecparam)
_ECP = {
    19: ("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
         "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
         "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
         "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    20: ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
         "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
         "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
         "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
    21: ("01" + "ff" * 65,
         "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf"
         "073573df883d2c34f1ef451fd46b503f00",
         "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ff"
         "a8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd1727"
         "3e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"),
}
_MODP = {}


def _ecp(group):
    p, b, g = _ECP[group]
    p, b, g = int(p, 16), int(b, 16), bytes.fromhex(g)[1:]
    n = (p.bit_length() + 7) // 8
    return p, b, int.from_bytes(g[:n], "big"), int.from_bytes(g[n:], "big"), n


def _ec_add(P, Q, p):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def _ec_mul_affine(k, P, p):
    R = None
    for bit in bin(k)[2:]:
        R = _ec_add(R, R, p)
        if bit == "1":
            R = _ec_add(R, P, p)
    return R


def _ec_mul(k, P, p):
    """k*P on an a = -3 curve: Jacobian coordinates (dbl-2001-b, madd-2007-bl), one inversion."""
    x2, y2 = P
    X, Y, Z = x2, y2, 1
    for bit in bin(k)[3:]:
        d, g = Z * Z % p, Y * Y % p
        be, al = X * g % p, 3 * (X - d) * (X + d) % p
        X3 = (al * al - 8 * be) % p
        Z = ((Y + Z) ** 2 - g - d) % p
        Y = (al * (4 * be - X3) - 8 * g * g) % p
        X = X3
        if bit == "1":
            zz = Z * Z % p
            H = (x2 * zz - X) % p
            if H == 0:                      # R == +-P: never for a scalar below the group order
                return _ec_mul_affine(k, P, p)
            r = 2 * (y2 * Z * zz - Y) % p
            hh = H * H % p
            i4 = 4 * hh % p
            J, V = H * i4 % p, X * i4 % p
            X3 = (r * r - J - 2 * V) % p
            Y = (r * (V - X3) - 2 * Y * J) % p
            Z = ((Z + H) ** 2 - zz - hh) % p
            X = X3
    zi = pow(Z, -1, p)
    return X * zi * zi % p, Y * zi * zi * zi % p


def _modp2048():
    """RFC 3526 group 14: 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476)."""
    if 14 not in _MODP:
        one = 1 << (1918 + 64)

        def atan_inv(x):            # arctan(1/x) in fixed point, for Machin's formula
            total = term = one // x
            n, sign = 1, 1
            while term:
                term //= x * x
                n, sign = n + 2, -sign
                total += sign * (term // n)
            return total

        pi = (16 * atan_inv(5) - 4 * atan_inv(239)) >> 64
        _MODP[14] = 2 ** 2048 - 2 ** 1984 - 1 + 2 ** 64 * (pi + 124476)
    return _MODP[14]


class DH:
    """One key pair for an IKE KE payload: ECP 19/20/21, MODP 14 or Curve25519 (31)."""

    def __init__(self, group):
        self.group = group
        if group == 31:
            self.priv = os.urandom(32)
            self.pub = pubkey(self.priv)
        elif group in _ECP:
            p, _, gx, gy, n = _ecp(group)
            self.priv = int.from_bytes(os.urandom(n), "big") % (p - 2) + 1
            x, y = _ec_mul(self.priv, (gx, gy), p)
            self.pub = x.to_bytes(n, "big") + y.to_bytes(n, "big")
        elif group == 14:
            self.priv = int.from_bytes(os.urandom(32), "big")
            self.pub = pow(2, self.priv, _modp2048()).to_bytes(256, "big")
        else:
            raise ValueError(f"DH group {group} not supported")

    def shared(self, peer):
        if self.group == 31:
            return x25519(self.priv, peer)
        if self.group in _ECP:
            p, b, _, _, n = _ecp(self.group)
            x, y = int.from_bytes(peer[:n], "big"), int.from_bytes(peer[n:2 * n], "big")
            if (y * y - x ** 3 + 3 * x - b) % p:
                raise ValueError("server's KE point is not on the curve")
            return _ec_mul(self.priv, (x, y), p)[0].to_bytes(n, "big")
        return pow(int.from_bytes(peer, "big"), self.priv, _modp2048()).to_bytes(256, "big")


# ---------------------------------------------------------------- WireGuard handshake initiation

_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
_ZERO_NONCE = bytes(12)


def _hash(b):
    return hashlib.blake2s(b).digest()


def _kdf(key, data, n):
    t0 = hmac.new(key, data, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(t0, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def tai64n(ns):
    return struct.pack(">QL", (1 << 62) + 10 + ns // 10 ** 9, ns % 10 ** 9)


class Peer:
    """Noise state up to the timestamp, for one (client key, server key) pair. A fresh ephemeral
    key per Peer; each probe then only encrypts its own timestamp and adds mac1."""

    def __init__(self, spriv, spub, rpub, ss):
        c = _hash(_CONSTRUCTION)
        h = _hash(_hash(c + _IDENTIFIER) + rpub)
        epriv = os.urandom(32)
        self.epub = pubkey(epriv)
        (c,) = _kdf(c, self.epub, 1)
        h = _hash(h + self.epub)
        c, k = _kdf(c, x25519(epriv, rpub), 2)
        self.est = chacha_seal(k, _ZERO_NONCE, spub, h)
        h = _hash(h + self.est)
        _, self.k = _kdf(c, ss, 2)
        self.h = h
        self.mac1_key = _hash(b"mac1----" + rpub)

    def initiation(self, header, sender, ts):
        ets = chacha_seal(self.k, _ZERO_NONCE, ts, self.h)
        msg = struct.pack("<LL", header, sender) + self.epub + self.est + ets
        return msg + hashlib.blake2s(msg, key=self.mac1_key, digest_size=16).digest() + bytes(16)


# ---------------------------------------------------------------- AmneziaWG framing

def _hrange(v):
    a, _, b = str(v).partition("-")
    return int(a), int(b or a)


class Obfs:
    """Plain WireGuard (preset None) or an AmneziaWG preset from the app's cache."""

    def __init__(self, preset=None, junk=True):
        p = preset or {}
        self.name = p.get("id", "plain")
        self.h = [_hrange(p.get(f"H{i}", i)) for i in (1, 2, 3, 4)]
        self.s1, self.s2 = int(p.get("S1", 0)), int(p.get("S2", 0))
        self.jc = int(p.get("Jc", 0)) if junk else 0
        self.jmin, self.jmax = int(p.get("Jmin", 0)), int(p.get("Jmax", 0))
        self.ipkts = [p[k] for k in ("I1", "I2", "I3", "I4", "I5") if p.get(k)] if junk else []
        self.counter = 0

    def header(self):
        lo, hi = self.h[0]
        return random.randint(lo, hi)

    def _ipacket(self, spec):
        out = b""
        for tag, arg in re.findall(r"<(\w+)\s*([^>]*)>", spec):
            arg = arg.strip()
            if tag == "b":
                out += bytes.fromhex(arg[2:] if arg.lower().startswith("0x") else arg)
            elif tag == "r":
                out += os.urandom(int(arg))
            elif tag == "rc":
                out += bytes(random.choice(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(int(arg)))
            elif tag == "rd":
                out += bytes(random.choice(b"0123456789") for _ in range(int(arg)))
            elif tag == "c":
                self.counter += 1
                out += struct.pack(">L", self.counter)
            elif tag == "t":
                out += struct.pack(">L", int(time.time()))
        return out

    def frames(self, init_msg):
        """Datagrams sent for one handshake: I-packets, junk, then the padded initiation."""
        out = [self._ipacket(s) for s in self.ipkts]
        out += [os.urandom(random.randint(self.jmin, max(self.jmin, self.jmax))) for _ in range(self.jc)]
        out.append(os.urandom(self.s1) + init_msg)
        return out

    def parse_reply(self, data):
        """Return (receiver_index, kind) for a handshake response or cookie reply, else None."""
        def in_range(v, r):
            return r[0] <= v <= r[1]
        if len(data) == self.s2 + 92:
            t, _, recv = struct.unpack_from("<LLL", data, self.s2)
            if in_range(t, self.h[1]):
                return recv, "response"
        if len(data) == 64:
            t, recv = struct.unpack_from("<LL", data, 0)
            if in_range(t, self.h[2]):
                return recv, "cookie"
        return None


# ---------------------------------------------------------------- inputs: key file and app cache

def load_conf(path=WG_CONF):
    p = Path(path).expanduser()
    if not p.exists():
        sys.exit(f"no WireGuard key at {p}. Run 'python3 wstest.py' and choose 'WireGuard key', or save a "
                 "config from Windscribe's WireGuard config generator there.")
    m = re.search(r"^\s*PrivateKey\s*=\s*(\S+)", p.read_text(), re.M)
    if not m:
        sys.exit(f"no PrivateKey in {p}")
    priv = base64.b64decode(m.group(1))
    return priv, pubkey(priv)


def load_cache(plist=PLIST):
    """Servers, port map and AmneziaWG presets from the Windscribe app's own cache.

    Each server: region, city, nickname, host, pubkey, disabled, ip (ip3: WireGuard/Stealth) and
    ike_ip (ip: what the hostname resolves to, used by IKEv2)."""
    if not Path(plist).exists():
        sys.exit(f"no Windscribe app cache at {plist}: install the Windscribe app and log in once")
    with open(plist, "rb") as f:
        d = plistlib.load(f)
    j = json.loads(d["wsnetSettings"])
    get = lambda k: json.loads(j[k]) if isinstance(j[k], str) else j[k]
    dcs = {}
    for loc in get("invLocations")["data"]["locations"]:
        for dc in loc["datacenters"]:
            dcs[dc["id"]] = dict(region=loc["name"], city=dc["city"], nickname=dc["nick"],
                                 pubkey=base64.b64decode(dc.get("wg_pubkey") or ""), disabled=dc["status"] != 1)
    servers = []
    for s in get("invServers")["servers"]:
        dc = dcs.get(s["dc_id"])
        if dc:
            servers.append(dict(dc, host=s["host"], ip=s.get("ip3") or "", ike_ip=s.get("ip") or ""))
    portmap = {p["protocol"]: [int(x) for x in p["ports"]] for p in get("portMap")["data"]["portmap"]}
    presets = {p["id"]: p for p in get("amneziawgUnblockParams")["data"]["params"]}
    return servers, portmap, presets


def default_preset(presets, country="IR"):
    for pid, p in presets.items():
        if country in p.get("countries", []):
            return pid
    return None


def filter_servers(servers, flt):
    servers = [s for s in servers if not s["disabled"]]
    if flt:
        rx = re.compile(flt, re.I)
        servers = [s for s in servers if rx.search(f"{s['region']} - {s['city']} - {s['nickname']}")]
    return servers


# ---------------------------------------------------------------- WireGuard scan

def wg_scan(spriv, spub, servers, ports, obfs, wait=2.5, tries=2, gap=0.002, progress=None):
    """Probe every server x port. Returns {(ip, port): (kind, rtt_ms)} for the ones that replied.

    Per server, probes on different ports go out at least one full round apart: a WireGuard server
    drops a second initiation from the same key within 20 ms, and the ports share one listener."""
    ss_cache, peers = {}, {}
    for s in servers:
        if s["pubkey"] not in ss_cache:
            ss_cache[s["pubkey"]] = x25519(spriv, s["pubkey"])
        peers[s["ip"]] = Peer(spriv, spub, s["pubkey"], ss_cache[s["pubkey"]])
        if progress:
            progress(f"keys {len(peers)}/{len(servers)}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.setblocking(False)
    sent, results, by_index, last = {}, {}, {}, {}
    ts_ns = time.time_ns()

    def drain(until):
        while True:
            left = until - time.monotonic()
            r, _, _ = select.select([sock], [], [], max(0, left))
            if not r:
                if left <= 0:
                    return
                continue
            while True:
                try:
                    data, _ = sock.recvfrom(4096)
                except OSError:
                    break
                got = obfs.parse_reply(data)
                if got and got[0] in by_index:
                    key = by_index[got[0]]
                    if key not in results:
                        results[key] = (got[1], round((time.monotonic() - sent[key]) * 1000))

    for attempt in range(tries):
        todo = [(s, p) for p in ports for s in servers if (s["ip"], p) not in results]
        if not todo:
            break
        n = len(todo)
        for i, (s, port) in enumerate(todo, 1):
            ts_ns += 1_000_000
            sender = random.getrandbits(32)
            while sender in by_index:
                sender = random.getrandbits(32)
            key = (s["ip"], port)
            by_index[sender] = key
            if time.monotonic() - last.get(s["ip"], -1) < 0.05:   # same server: stay over 20 ms apart
                drain(last[s["ip"]] + 0.05)
            last[s["ip"]] = time.monotonic()
            frames = obfs.frames(peers[s["ip"]].initiation(obfs.header(), sender, tai64n(ts_ns)))
            for f in frames:
                while True:
                    try:
                        sock.sendto(f, (s["ip"], port))
                        break
                    except (BlockingIOError, InterruptedError):
                        drain(time.monotonic() + 0.005)
                    except OSError as e:
                        if e.errno in (55, 105):  # ENOBUFS: socket buffer full, let it drain
                            drain(time.monotonic() + 0.01)
                        else:
                            break                   # no route etc: counts as no reply
            sent[key] = time.monotonic()
            drain(time.monotonic() + gap)
            if progress and i % 50 == 0:
                progress(f"try {attempt + 1}: sent {i}/{n}, replies {len(results)}")
        drain(time.monotonic() + wait)
    sock.close()
    return results


# ---------------------------------------------------------------- IKEv2 probe (RFC 7296)

IKE_SA_INIT, IKE_AUTH = 34, 35
F_INITIATOR, F_RESPONSE = 0x08, 0x20
PT_SA, PT_KE, PT_IDI, PT_CERT, PT_NONCE, PT_NOTIFY = 33, 34, 35, 37, 40, 41
PT_TSI, PT_TSR, PT_SK, PT_CP, PT_EAP, PT_SKF = 44, 45, 46, 47, 48, 53
N_NO_PROPOSAL, N_INVALID_KE = 14, 17
N_NATD_SRC, N_NATD_DST, N_COOKIE, N_FRAG = 16388, 16389, 16390, 16430
ENCR_AES_CBC, ENCR_AES_GCM16, ENCR_CHACHA = 12, 20, 28
ENCR_NAMES = {ENCR_AES_CBC: "aes-cbc", ENCR_AES_GCM16: "aes-gcm", ENCR_CHACHA: "chacha20poly1305"}
PRF_HASH = {2: hashlib.sha1, 5: hashlib.sha256, 6: hashlib.sha384, 7: hashlib.sha512}
INTEG = {2: (hashlib.sha1, 20, 12), 12: (hashlib.sha256, 32, 16),       # id: (hash, key len, ICV len)
         13: (hashlib.sha384, 48, 24), 14: (hashlib.sha512, 64, 32)}
DH_GROUPS = (20, 21, 19, 14, 31)        # ecp384 first: what Windscribe's servers pick
GROUP_NAMES = {14: "modp2048", 19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519"}


def _chain(items):
    """[(payload type, body)] -> (first type, payloads joined with generic headers)."""
    out = b""
    for i, (_, body) in enumerate(items):
        nxt = items[i + 1][0] if i + 1 < len(items) else 0
        out += struct.pack(">BBH", nxt, 0, 4 + len(body)) + body
    return (items[0][0] if items else 0), out


def _parse_chain(np, data):
    out, off = [], 0
    while np and off + 4 <= len(data):
        nxt, _, ln = struct.unpack_from(">BBH", data, off)
        if ln < 4 or off + ln > len(data):
            break
        out.append((np, data[off + 4:off + ln]))
        np, off = nxt, off + ln
    return out


def _ike_hdr(spi_i, spi_r, np, exch, flags, mid, length):
    return spi_i + spi_r + struct.pack(">BBBBLL", np, 0x20, exch, flags, mid, length)


def _notify(ntype, data=b""):
    return struct.pack(">BBH", 0, 0, ntype) + data


def _notifies(payloads):
    out = {}
    for t, b in payloads:
        if t == PT_NOTIFY and len(b) >= 4:
            out[struct.unpack_from(">H", b, 2)[0]] = b[4 + b[1]:]
    return out


def _sa(proposals):
    """[(protocol id, spi, [(transform type, id, key bits)])] -> SA payload body."""
    out = b""
    for n, (proto, spi, trs) in enumerate(proposals, 1):
        body = b""
        for m, (ttype, tid, bits) in enumerate(trs, 1):
            attr = struct.pack(">HH", 0x800E, bits) if bits else b""
            body += struct.pack(">BBHBBH", 0 if m == len(trs) else 3, 0, 8 + len(attr), ttype, 0, tid) + attr
        out += struct.pack(">BBHBBBB", 0 if n == len(proposals) else 2, 0, 8 + len(spi) + len(body),
                           n, proto, len(spi), len(trs)) + spi + body
    return out


def _parse_sa(body):
    """First proposal of an SA payload -> {transform type: (id, key bits)}."""
    _, _, _, _, _, spisz, ntr = struct.unpack_from(">BBHBBBB", body, 0)
    off, chosen = 8 + spisz, {}
    for _ in range(ntr):
        _, _, tlen, ttype, _, tid = struct.unpack_from(">BBHBBH", body, off)
        bits, a = None, off + 8
        while a + 4 <= off + tlen:
            at, av = struct.unpack_from(">HH", body, a)
            if at == 0x800E:
                bits = av
            a += 4 if at & 0x8000 else 4 + av
        chosen[ttype] = (tid, bits)
        off += tlen
    return chosen


def _ike_proposals():
    """Proposal 1 is what Windscribe's macOS IKEv2 profile uses (AES-256-GCM, SHA-256, ECP384), so
    the probe looks like the app and the server answers it in one round trip. 2 and 3 are fallbacks."""
    prf = [(2, 5, 0), (2, 6, 0), (2, 7, 0), (2, 2, 0)]
    dh = [(4, g, 0) for g in DH_GROUPS]
    app = [(1, ENCR_AES_GCM16, 256), (2, 5, 0), (4, 20, 0)]
    aead = [(1, ENCR_AES_GCM16, 256), (1, ENCR_AES_GCM16, 128), (1, ENCR_CHACHA, 0)]
    cbc = [(1, ENCR_AES_CBC, 256), (1, ENCR_AES_CBC, 128), (3, 12, 0), (3, 13, 0), (3, 14, 0), (3, 2, 0)]
    return [(1, b"", app), (1, b"", aead + prf + dh), (1, b"", cbc + prf + dh)]


def _prf_plus(hf, key, seed, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(key, t + seed + bytes([i]), hf).digest()
        out, i = out + t, i + 1
    return out[:n]


def _aead_seal(encr, key, iv, plain, aad):
    k, salt = key[:-4], key[-4:]
    return (chacha_seal if encr == ENCR_CHACHA else gcm_seal)(k, salt + iv, plain, aad)


def _aead_open(encr, key, iv, data, aad):
    k, salt = key[:-4], key[-4:]
    return (chacha_open if encr == ENCR_CHACHA else gcm_open)(k, salt + iv, data, aad)


class IkeProbe:
    """One IKEv2 exchange with one server:port.

    Plain mode sends IKE_SA_INIT and records the first answer. Deep mode then derives the keys,
    sends IKE_AUTH with an identity but no AUTH payload (the start of an EAP login, no password
    involved) and waits for the server's reply: its certificate, AUTH and an EAP challenge, usually
    several kB split into IKE fragments (RFC 7383). That is the packet DPI and lossy paths tend to
    kill, so getting all of it back is a far better sign than a bare IKE_SA_INIT answer."""

    def __init__(self, ip, port, deep, keys):
        self.ip, self.port, self.deep, self.keys = ip, port, deep, keys
        self.spi_i, self.spi_r = os.urandom(8), bytes(8)
        self.ni = os.urandom(32)
        self.idi = ("".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(8)) + "-" +
                    "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(7))).encode()
        self.group, self.cookie, self.retries = DH_GROUPS[0], b"", 0
        self.state = "init"                 # init: IKE_SA_INIT out; auth: IKE_AUTH out; done
        self.reply = self.rtt = self.auth = self.auth_rtt = self.proposal = self.note = ""
        self.auth_bytes, self.frags, self.total = 0, {}, 0
        self.dst = port
        self.msg = self._sa_init()
        self.sent_at = 0.0

    def datagram(self):
        return bytes(4) + self.msg if self.dst == 4500 else self.msg    # non-ESP marker on 4500

    def auth_label(self):
        if not self.deep:
            return ""
        if self.state == "auth":
            return f"frag {len(self.frags)}/{self.total}" if self.frags else "silent"
        return self.auth

    def _sa_init(self):
        natd_dst = hashlib.sha1(self.spi_i + bytes(8) + socket.inet_aton(self.ip) + struct.pack(">H", self.port)).digest()
        items = [(PT_NOTIFY, _notify(N_COOKIE, self.cookie))] if self.cookie else []
        items += [(PT_SA, _sa(_ike_proposals())),
                  (PT_KE, struct.pack(">HH", self.group, 0) + self.keys(self.group).pub),
                  (PT_NONCE, self.ni),
                  # a source hash that cannot match tells the server we are behind NAT, so IKE_AUTH
                  # moves to UDP 4500, as it does for nearly every real client
                  (PT_NOTIFY, _notify(N_NATD_SRC, os.urandom(20))),
                  (PT_NOTIFY, _notify(N_NATD_DST, natd_dst)),
                  (PT_NOTIFY, _notify(N_FRAG))]
        np, body = _chain(items)
        return _ike_hdr(self.spi_i, bytes(8), np, IKE_SA_INIT, F_INITIATOR, 0, 28 + len(body)) + body

    def on_reply(self, data, now):
        """Handle one IKE message from the server. Returns True when self.msg must go out now."""
        np, _, exch, flags, mid, length = struct.unpack_from(">BBBBLL", data, 16)
        if not flags & F_RESPONSE or length > len(data):
            return False
        took = round((now - self.sent_at) * 1000)
        if exch == IKE_SA_INIT and mid == 0 and self.state == "init":
            return self._on_sa_init(data, np, length, took)
        if exch == IKE_AUTH and mid == 1 and self.state == "auth" and data[8:16] == self.spi_r:
            self._on_auth(data, np, length, took)
        return False

    def _on_sa_init(self, data, np, length, took):
        pl = _parse_chain(np, data[28:length])
        notes, types = _notifies(pl), {t for t, _ in pl}
        if {PT_SA, PT_KE, PT_NONCE} <= types:
            kind = "init"
        elif N_COOKIE in notes:
            kind = "cookie"
        elif N_INVALID_KE in notes:
            kind = "badke"
        elif N_NO_PROPOSAL in notes:
            kind = "noprop"
        else:
            kind = "n" + "+".join(str(n) for n in sorted(notes)) if notes else "other"
        if self.rtt == "":
            self.rtt, self.reply = took, kind
        if kind == "init":
            self.reply = "init"
        if not self.deep:
            self.state = "done"
            return False
        if kind in ("cookie", "badke") and self.retries < 3:
            self.retries += 1
            if kind == "cookie":
                self.cookie = notes[N_COOKIE]
            else:
                want = int.from_bytes(notes[N_INVALID_KE][:2], "big")
                if want not in GROUP_NAMES:
                    self.state, self.note = "done", f"server wants DH group {want}, not built in"
                    return False
                self.group = want
            self.msg = self._sa_init()
            return True
        if kind != "init":
            self.state = "done"
            self.note = "server accepted none of our proposals" if kind == "noprop" else f"IKE_SA_INIT answer {kind}"
            return False
        self.spi_r = data[8:16]
        try:
            self._derive(pl)
        except (KeyError, ValueError, StopIteration, struct.error) as e:
            self.state, self.note = "done", f"key setup failed: {e}"[:100]
            return False
        self.msg = self._seal(IKE_AUTH, 1, self._auth_payloads())
        self.dst, self.state = 4500, "auth"
        return True

    def _derive(self, pl):
        chosen = _parse_sa(next(b for t, b in pl if t == PT_SA))
        ke = next(b for t, b in pl if t == PT_KE)
        nr = next(b for t, b in pl if t == PT_NONCE)
        (encr, bits), (prf, _) = chosen[1], chosen[2]
        group = struct.unpack_from(">H", ke)[0]
        if encr not in ENCR_NAMES or prf not in PRF_HASH or group != self.group:
            raise ValueError(f"unexpected proposal {chosen}")
        self.encr, self.aead = encr, encr != ENCR_AES_CBC
        self.integ = 0 if self.aead else chosen[3][0]
        hf = PRF_HASH[prf]
        ek = 32 if encr == ENCR_CHACHA else (bits or 128) // 8
        salt = 4 if self.aead else 0
        ik = 0 if self.aead else INTEG[self.integ][1]
        pk = hf().digest_size
        skeyseed = hmac.new(self.ni + nr, self.keys(group).shared(ke[4:]), hf).digest()
        km = _prf_plus(hf, skeyseed, self.ni + nr + self.spi_i + self.spi_r, 3 * pk + 2 * ik + 2 * (ek + salt))
        o = pk                                                  # SK_d | SK_ai | SK_ar | SK_ei | SK_er | ...
        self.sk_ai, self.sk_ar = km[o:o + ik], km[o + ik:o + 2 * ik]
        o += 2 * ik
        self.sk_ei, self.sk_er = km[o:o + ek + salt], km[o + ek + salt:o + 2 * (ek + salt)]
        name = ENCR_NAMES[encr] + (str(ek * 8) if encr != ENCR_CHACHA else "")
        self.proposal = f"{name}/{hf().name}/{GROUP_NAMES[group]}"

    def _auth_payloads(self):
        idi = b"\x02\x00\x00\x00" + self.idi                        # ID_FQDN, like a username
        cp = struct.pack(">B3xHHHH", 1, 1, 0, 3, 0)                  # CFG_REQUEST: IPv4 address, DNS
        spi = os.urandom(4)
        esp = _sa([(3, spi, [(1, ENCR_AES_GCM16, 256), (1, ENCR_AES_GCM16, 128), (5, 0, 0)]),
                   (3, spi, [(1, ENCR_AES_CBC, 256), (1, ENCR_AES_CBC, 128), (3, 12, 0), (3, 2, 0), (5, 0, 0)])])
        ts = b"\x01\x00\x00\x00" + struct.pack(">BBHHH", 7, 0, 16, 0, 65535) + bytes(4) + b"\xff" * 4
        return [(PT_IDI, idi), (PT_CP, cp), (PT_SA, esp), (PT_TSI, ts), (PT_TSR, ts)]

    def _seal(self, exch, mid, items):
        np, inner = _chain(items)
        if self.aead:
            iv, plain, icv = os.urandom(8), inner + b"\x00", 16
        else:
            pad = -(len(inner) + 1) % 16
            iv, plain, icv = os.urandom(16), inner + bytes(pad) + bytes([pad]), INTEG[self.integ][2]
        sk_len = 4 + len(iv) + len(plain) + icv
        head = (_ike_hdr(self.spi_i, self.spi_r, PT_SK, exch, F_INITIATOR, mid, 28 + sk_len) +
                struct.pack(">BBH", np, 0, sk_len))
        if self.aead:
            return head + iv + _aead_seal(self.encr, self.sk_ei, iv, plain, head)
        msg = head + iv + cbc_encrypt(self.sk_ei, iv, plain)
        return msg + hmac.new(self.sk_ai, msg, INTEG[self.integ][0]).digest()[:icv]

    def _on_auth(self, data, np, length, took):
        if self.auth_rtt == "":
            self.auth_rtt = took
        body = data[28:length]
        if np == PT_SKF and len(body) >= 8:
            nxt, _, ln = struct.unpack_from(">BBH", body, 0)
            num, total = struct.unpack_from(">HH", body, 4)
            if 1 <= num <= total and num not in self.frags:
                self.frags[num] = (nxt, data[:36], body[8:ln])
                self.auth_bytes += len(data)
                self.total = total
            if self.total and len(self.frags) == self.total:
                self._finish(self.frags[1][0], [self.frags[i][1:] for i in range(1, self.total + 1)])
        elif np == PT_SK and len(body) >= 4:
            nxt, _, ln = struct.unpack_from(">BBH", body, 0)
            self.auth_bytes += len(data)
            self._finish(nxt, [(data[:32], body[4:ln])])

    def _finish(self, first, parts):
        self.state = "done"
        self.note = f"{len(parts)} fragment{'s' if len(parts) > 1 else ''}, {self.auth_bytes} B"
        if not self.aead:
            self.auth = "reply"             # AES-CBC: not decrypted here; the reply itself is the result
            return
        inner = b""
        for aad, rest in parts:
            plain = _aead_open(self.encr, self.sk_er, rest[:8], rest[8:], aad)
            if not plain:
                self.auth = "badicv"
                return
            inner += plain[:len(plain) - 1 - plain[-1]]
        pl = _parse_chain(first, inner)
        types = {t for t, _ in pl}
        errors = sorted(n for n in _notifies(pl) if n < 16384)
        self.auth = "n" + "+".join(map(str, errors)) if errors else ("eap" if PT_EAP in types else "ok")
        if PT_CERT in types:
            self.note += f", {sum(1 for t, _ in pl if t == PT_CERT)} cert"


def ike_scan(servers, ports, deep=False, wait=3.0, tries=2, gap=0.002, progress=None):
    """Probe every server x port. Returns {(ip, port): IkeProbe}."""
    keys = {}

    def key(group):
        if group not in keys:
            keys[group] = DH(group)
        return keys[group]

    probes = [IkeProbe(s["ip"], p, deep, key) for p in ports for s in servers]
    by_spi = {pr.spi_i: pr for pr in probes}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
    sock.setblocking(False)

    def send(pr):
        data = pr.datagram()
        for _ in range(100):
            try:
                sock.sendto(data, (pr.ip, pr.dst))
                break
            except (BlockingIOError, InterruptedError):
                drain(time.monotonic() + 0.005)
            except OSError as e:
                if e.errno in (55, 105):    # ENOBUFS
                    drain(time.monotonic() + 0.01)
                else:
                    break
        pr.sent_at = time.monotonic()

    def drain(until):
        while True:
            left = until - time.monotonic()
            r, _, _ = select.select([sock], [], [], max(0, left))
            if not r:
                if left <= 0:
                    return
                continue
            while True:
                try:
                    data, addr = sock.recvfrom(65535)
                except OSError:
                    break
                now = time.monotonic()
                if addr[1] == 4500:
                    if data[:4] != bytes(4):
                        continue            # ESP, not IKE
                    data = data[4:]
                pr = by_spi.get(data[:8]) if len(data) >= 28 else None
                if not pr or pr.ip != addr[0]:
                    continue
                try:
                    again = pr.on_reply(data, now)
                except (struct.error, ValueError, IndexError, KeyError) as e:
                    pr.state, pr.note, again = "done", f"bad reply: {e}"[:100], False
                if again:
                    send(pr)

    def count():
        msg = f"IKE_SA_INIT answers {sum(1 for p in probes if p.reply)}"
        if deep:
            msg += f", IKE_AUTH answers {sum(1 for p in probes if p.auth_rtt != '')}"
        return msg

    for attempt in range(tries):
        todo = probes if attempt == 0 else [p for p in probes if p.state != "done"]
        if not todo:
            break
        for i, pr in enumerate(todo, 1):
            send(pr)
            drain(time.monotonic() + gap)
            if progress and i % 50 == 0:
                progress(f"try {attempt + 1}: sent {i}/{len(todo)}, {count()}")
        drain(time.monotonic() + wait)
        late = [p.sent_at for p in probes if p.state == "auth"]
        if late:                            # IKE_AUTH sent near the end still gets a full wait
            drain(max(late) + wait)
        if progress:
            progress(f"try {attempt + 1} done, {count()}")
    sock.close()
    return {(pr.ip, pr.port): pr for pr in probes}


# ---------------------------------------------------------------- probe commands

def offline_run(args, name, work):
    """Run work(progress) with the VPN disconnected (unless --keep-vpn), then restore it."""
    r = Runner(args, name)

    def on_term(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_term)
    tty = sys.stdout.isatty()
    prog = (lambda m: print(f"\r  {m}\x1b[K", end="", flush=True)) if tty else None
    results, t0 = {}, time.monotonic()
    try:
        if args.keep_vpn:
            print("Probing through the current VPN (--keep-vpn): only checks the probe itself works.")
        else:
            r.remember_state()
            print("Disconnecting the VPN for the scan ...", flush=True)
            if not wait_disconnected():
                print("warning: app still not disconnected, probes may go through the tunnel")
            if status().get("Firewall", "").startswith("On"):
                print("warning: Windscribe firewall is On while disconnected; it may block the probes")
        results = work(prog)
        if tty:
            print("\r\x1b[K", end="")
        print(f"scan took {time.monotonic() - t0:.0f} s")
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        r.finish()
    return r, results


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def cmd_scan(args):
    spriv, spub = load_conf(args.wg_conf)
    servers, portmap, presets = load_cache()
    servers = filter_servers([s for s in servers if s["ip"] and len(s["pubkey"]) == 32], args.filter)
    ports = parse_ports(args.ports) if args.ports else portmap.get("wg", [])
    pid = None if args.preset == "plain" else (args.preset or default_preset(presets))
    if pid and pid not in presets:
        sys.exit(f"unknown preset {pid}; choose plain or one of: " +
                 ", ".join(f"{k} ({v['title']})" for k, v in presets.items()))
    obfs = Obfs(presets.get(pid), junk=not args.no_junk)
    title = presets[pid]["title"] if pid else "plain WireGuard"
    print(f"== scan: {len(servers)} servers x {len(ports)} ports = {len(servers) * len(ports)} handshakes, "
          f"format: {title}{'' if obfs.jc or not pid else ', no junk'}")
    if args.dry_run or not servers or not ports:
        return
    r, results = offline_run(args, "scan", lambda prog: wg_scan(
        spriv, spub, servers, ports, obfs, wait=args.wait, tries=args.tries, progress=prog))
    now = datetime.datetime.now().isoformat(timespec="seconds")
    rows = []
    for s in servers:
        for p in ports:
            kind, ms = results.get((s["ip"], p), ("", ""))
            rows.append(dict(time=now, preset=pid or "plain", region=s["region"], city=s["city"],
                             nickname=s["nickname"], host=s["host"].split(".")[0], ip=s["ip"],
                             port=p, reply=kind, rtt_ms=ms))
    write_csv(r.path, SCAN_FIELDS, rows)
    print_probe_summary(rows, "wireguard", args.top)
    print(f"\nCSV: {r.path}")


def cmd_ike(args):
    servers, _, _ = load_cache()
    servers = filter_servers([dict(s, ip=s["ike_ip"]) for s in servers if s["ike_ip"]], args.filter)
    ports = parse_ports(args.ports)
    what = "IKE_SA_INIT, then IKE_AUTH without a password" if args.auth else "IKE_SA_INIT only"
    print(f"== ike: {len(servers)} servers x {len(ports)} ports = {len(servers) * len(ports)} probes, {what}")
    if args.dry_run or not servers or not ports:
        return
    r, results = offline_run(args, "ike", lambda prog: ike_scan(
        servers, ports, deep=args.auth, wait=args.wait, tries=args.tries, progress=prog))
    now = datetime.datetime.now().isoformat(timespec="seconds")
    rows = []
    for s in servers:
        for p in ports:
            pr = results.get((s["ip"], p))
            row = dict(time=now, mode="auth" if args.auth else "init", region=s["region"], city=s["city"],
                       nickname=s["nickname"], host=s["host"].split(".")[0], ip=s["ip"], port=p)
            if pr:
                row.update(reply=pr.reply, rtt_ms=pr.rtt, auth=pr.auth_label(), auth_rtt_ms=pr.auth_rtt,
                           auth_bytes=pr.auth_bytes or "", proposal=pr.proposal, note=pr.note)
            rows.append({k: row.get(k, "") for k in IKE_FIELDS})
    write_csv(r.path, IKE_FIELDS, rows)
    print_probe_summary(rows, "ikev2", args.top)
    print(f"\nCSV: {r.path}")


# ---------------------------------------------------------------- connect commands

def cmd_quick(args):
    locs = get_locations()
    tests = quick_tests(args, locs)
    if args.dry_run:
        return show_dry(tests)
    execute(args, "quick", [("quick", lambda r: tests)])


def cmd_sweep(args):
    _, locs = get_locations()
    tests = sweep_tests(parse_combo_list(args.combo), args, locs)
    if args.dry_run:
        return show_dry(tests)
    execute(args, "sweep", [("sweep", lambda r: tests)])


def cmd_full(args):
    locs = get_locations()
    q = quick_tests(args, locs)
    if args.dry_run:
        print("quick phase:")
        show_dry(q)
        print(f"then sweep: top {args.top} working combos x {len(pick_locations(locs[1], args.scope, args.filter))} locations")
        return

    def sweep_phase(r):
        good = sorted([x for x in r.rows if x["verdict"] in ("OK", "PARTIAL")], key=sort_key)
        combos = []
        for x in good:
            c = (x["protocol"], int(x["port"]))
            if c not in combos:
                combos.append(c)
        combos = combos[:args.top]
        if not combos:
            print("\nNo combo passed the quick phase, nothing to sweep.")
            return None
        print("\nSweeping with: " + ", ".join(f"{p}:{n}" for p, n in combos))
        return sweep_tests(combos, args, locs[1])

    execute(args, "full", [("quick", lambda r: q), ("sweep", sweep_phase)])


def cmd_report(args):
    with open(args.csv, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit("empty CSV")
    if "verdict" in rows[0]:
        print_table(rows)
    elif "mode" in rows[0]:
        print_probe_summary(rows, "ikev2", args.top)
    elif "reply" in rows[0]:
        print_probe_summary(rows, "wireguard", args.top)
    else:
        sys.exit("not a wstest CSV")


# ---------------------------------------------------------------- self-test

def selftest():
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    assert x25519(k, u).hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", "x25519"
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    assert pubkey(a).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "x25519 base"
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
          b"future, sunscreen would be it.")
    out = chacha_seal(key, nonce, pt, aad)
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2", "chacha20"
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", "poly1305"
    assert chacha_open(key, nonce, out, aad) == pt, "chacha20-poly1305 open"

    block = bytes.fromhex("00112233445566778899aabbccddeeff")              # FIPS-197 appendix C
    assert AES(bytes(range(16))).block(block).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", "aes-128"
    assert AES(bytes(range(32))).block(block).hex() == "8ea2b7ca516745bfeafc49904b496089", "aes-256"
    assert gcm_seal(bytes(16), bytes(12), bytes(16), b"").hex() == (                # GCM spec test case 2
        "0388dace60b6a392f328c2b971b2fe78" "ab6e47d42cec13bdf53a67b21257bddf"), "aes-gcm"
    gk, gn = bytes.fromhex("feffe9928665731c6d6a8f9467308308"), bytes.fromhex("cafebabefacedbaddecaf888")
    gp = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    ga = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    sealed = gcm_seal(gk, gn, gp, ga)                                          # GCM spec test case 4
    assert sealed[-16:].hex() == "5bc94fbc3221a5db94fae95ae7121a47", "aes-gcm with aad"
    assert gcm_open(gk, gn, sealed, ga) == gp, "aes-gcm open"

    assert f"{_modp2048():X}".startswith("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"), "modp2048"
    assert f"{_modp2048():X}".endswith("15728E5A8AACAA68FFFFFFFFFFFFFFFF"), "modp2048"
    timing = []
    for g in (19, 20, 21, 14, 31):
        if g in _ECP:
            p, b, gx, gy, _ = _ecp(g)
            assert (gy * gy - gx ** 3 + 3 * gx - b) % p == 0, f"{GROUP_NAMES[g]} generator"
            k = int.from_bytes(os.urandom(32), "big")
            assert _ec_mul(k, (gx, gy), p) == _ec_mul_affine(k, (gx, gy), p), f"{GROUP_NAMES[g]} jacobian"
        t = time.monotonic()
        x, y = DH(g), DH(g)
        assert x.shared(y.pub) == y.shared(x.pub), f"{GROUP_NAMES[g]} agreement"
        timing.append(f"{GROUP_NAMES[g]} {(time.monotonic() - t) / 4 * 1000:.0f} ms")
    print("selftest OK: x25519, chacha20-poly1305, aes, aes-gcm, ecp256/384/521, modp2048")
    print("  cost per DH operation: " + ", ".join(timing))


# ---------------------------------------------------------------- command line

def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--tag", default="", help="free text stored in every row, e.g. the AmneziaWG preset in use")
    common.add_argument("--connect-timeout", type=int, default=20, metavar="SEC", help="give up on a connect after SEC seconds (default 20; the app itself times a node out at 20)")
    common.add_argument("--url", default=DEFAULT_URL, help=f"URL test target (default {DEFAULT_URL})")
    common.add_argument("--no-speed", action="store_true", help="skip the 5 MB download test")
    common.add_argument("--no-restore", action="store_true", help="do not reconnect to the starting location at the end")
    common.add_argument("--dry-run", action="store_true", help="list the planned tests and exit; connects nothing")
    common.add_argument("--out", default=str(RESULTS), help="results folder")

    probe = argparse.ArgumentParser(add_help=False)
    probe.add_argument("--filter", help="regex on 'Region - City - Nickname', e.g. 'Germany|Netherlands|Turkey'")
    probe.add_argument("--keep-vpn", action="store_true", help="probe through the current VPN; only to check the probe works")
    probe.add_argument("--top", type=int, default=15, help="how many fastest location:port combos to list (default 15)")
    probe.add_argument("--tries", type=int, default=2, help="passes; later passes re-probe only the silent ones (default 2)")
    probe.add_argument("--no-restore", action="store_true", help="stay disconnected after the scan")
    probe.add_argument("--dry-run", action="store_true", help="show the plan and exit; disconnects nothing")
    probe.add_argument("--out", default=str(RESULTS), help="results folder")

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", parents=[probe], help="real WireGuard handshake to every server x port, VPN off (~30 s)")
    p.add_argument("--ports", help="comma list of WireGuard ports (default: all the app offers)")
    p.add_argument("--preset", help="AmneziaWG preset letter, or 'plain' (default: the app's preset for IR)")
    p.add_argument("--no-junk", action="store_true", help="skip junk and I1 packets (less upload, less like the app)")
    p.add_argument("--wg-conf", default=str(WG_CONF), help="WireGuard config from Windscribe's config generator")
    p.add_argument("--wait", type=float, default=2.5, help="seconds to wait for late replies after each pass")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("ike", parents=[probe], help="IKEv2 IKE_SA_INIT to every server on UDP 500/4500, VPN off (~30 s)")
    p.add_argument("--ports", default="500,4500", help="comma list of UDP ports (default 500,4500)")
    p.add_argument("--auth", action="store_true", help="deep mode: also send IKE_AUTH (no password) and wait for "
                                                       "the server's certificate reply over UDP 4500")
    p.add_argument("--wait", type=float, default=3.0, help="seconds to wait for late replies after each pass")
    p.set_defaults(func=cmd_ike)

    p = sub.add_parser("quick", parents=[common], help="every protocol:port on one location")
    p.add_argument("--location", help="nickname or city (default: the app's Best Location)")
    p.add_argument("--only", help="comma list of protocol or protocol:port, e.g. stealth,wstunnel,udp:443")
    p.set_defaults(func=cmd_quick)

    for name, helptext in (("sweep", "given combos across locations"),
                           ("full", "quick, then sweep with the best combos")):
        p = sub.add_parser(name, parents=[common], help=helptext)
        if name == "sweep":
            p.add_argument("--combo", required=True, help="comma list of protocol:port, e.g. stealth:443,wstunnel:443")
        else:
            p.add_argument("--top", type=int, default=2, help="how many working combos to sweep with (default 2)")
            p.add_argument("--location", help="quick-phase location (default: Best Location)")
            p.add_argument("--only", help="restrict quick-phase combos, as in quick --only")
        p.add_argument("--scope", choices=["city", "region", "all"], default="city",
                       help="one datacenter per city (default), per region, or all datacenters")
        p.add_argument("--filter", help="regex on 'Region - City - Nickname', e.g. 'Germany|Netherlands|Turkey'")
        p.set_defaults(func=cmd_sweep if name == "sweep" else cmd_full)

    p = sub.add_parser("report", help="print the summary of an earlier CSV")
    p.add_argument("csv")
    p.add_argument("--top", type=int, default=15, help="for scan CSVs: how many fastest combos to list")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("selftest", help="check the built-in crypto against published test vectors")
    p.set_defaults(func=lambda args: selftest())
    return ap


def dispatch(argv):
    args = build_parser().parse_args(argv)
    if args.cmd not in ("report", "selftest") and not os.access(CLI, os.X_OK):
        sys.exit(f"windscribe-cli not found at {CLI} (install the Windscribe app, or set WINDSCRIBE_CLI)")
    args.func(args)


# ---------------------------------------------------------------- terminal menu

COLOR = sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ


def _c(code):
    return lambda s: f"\x1b[{code}m{s}\x1b[0m" if COLOR else str(s)


bold, dim, cyan, green, yellow, red = _c("1"), _c("2"), _c("36"), _c("32"), _c("33"), _c("31")


def ask(question, default=""):
    hint = f" {dim('[' + default + ']')}" if default else ""
    return input(f"  {question}{hint}: ").strip() or default


def ask_yes(question, default=True):
    s = input(f"  {question} {dim('[Y/n]' if default else '[y/N]')}: ").strip().lower()
    return default if not s else s.startswith("y")


def _numbers(text, n):
    out = []
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        a, _, b = part.partition("-")
        if not a.isdigit() or (b and not b.isdigit()):
            return None
        lo, hi = int(a), int(b or a)
        if not 1 <= lo <= hi <= n:
            return None
        out += [i - 1 for i in range(lo, hi + 1) if i - 1 not in out]
    return out or None


def pick(question, options, default="", multi=False):
    """Numbered list; returns a list of 0-based indexes. multi accepts '1,3' and '2-5'."""
    width = max(len(o) for o in options) + 8
    cols = max(1, min(4, 88 // width)) if len(options) > 10 else 1
    rows = -(-len(options) // cols)
    for r in range(rows):
        cells = []
        for c in range(cols):
            i = c * rows + r
            if i < len(options):
                cells.append(f"   {cyan(f'{i + 1:>2}')}  {options[i]:<{width - 7}}")
        print("".join(cells).rstrip())
    while True:
        s = ask(question, default)
        if multi and s.lower() == "all":
            return list(range(len(options)))
        got = _numbers(s, len(options))
        if got and (multi or len(got) == 1):
            return got
        print(red(f"  Pick {'numbers' if multi else 'one number'} from the list above."))


def setup_wg_key():
    print(f"""
  The WireGuard scan sends real handshakes signed with your own WireGuard key; a server
  ignores keys it does not know. Get a config once from Windscribe's website: your account,
  WireGuard config generator, any location, download the .conf file.
  Then drag that file into this window, or paste its PrivateKey value.
""")
    s = ask("File or PrivateKey").strip().strip("'\"").replace("\\ ", " ")
    if not s:
        return False
    path = Path(s).expanduser()
    text = path.read_text(errors="replace") if path.is_file() else s
    m = re.search(r"PrivateKey\s*=\s*(\S+)", text)
    key = m.group(1) if m else text.strip()
    try:
        raw = base64.b64decode(key, validate=True)
    except ValueError:
        raw = b""
    if len(raw) != 32:
        print(red("  That is not a WireGuard private key (44 characters of base64)."))
        return False
    WG_CONF.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(WG_CONF, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"[Interface]\nPrivateKey = {key}\n")
    os.chmod(WG_CONF, 0o600)
    print(green(f"  Saved to {WG_CONF} (readable by you only)."))
    return True


def _filter_arg():
    flt = ask("Only some locations? Regex, e.g. Germany|Turkey|Frankfurt (Return = all)")
    if flt:
        try:
            re.compile(flt)
        except re.error as e:
            print(red(f"  Bad regex ({e}); scanning all locations."))
            return []
        return ["--filter", flt]
    return []


def _start_offline(argv):
    print(dim("  The VPN disconnects for the scan and reconnects to the current location after."))
    return argv if ask_yes("Start?") else None


def act_wg_scan():
    if not WG_CONF.exists():
        print(yellow("\n  The WireGuard scan needs your WireGuard key first."))
        if not setup_wg_key():
            return None
    _, portmap, presets = load_cache()
    argv = ["scan"] + _filter_arg()
    ports = ",".join(map(str, portmap.get("wg", [])))
    p = ask(f"Ports (Return = all: {ports})")
    if p:
        argv += ["--ports", p]
    ids, default = list(presets), default_preset(presets)
    print("\n  Handshake format:")
    opts = ["plain WireGuard"] + [f"AmneziaWG {k}: {presets[k].get('title', '')}" +
                                  (" (app default here)" if k == default else "") for k in ids]
    i = pick("Format", opts, str(ids.index(default) + 2) if default in ids else "1")[0]
    argv += ["--preset", "plain" if i == 0 else ids[i - 1]]
    return _start_offline(argv)


def act_ike(deep):
    argv = ["ike"] + (["--auth"] if deep else []) + _filter_arg()
    p = ask("UDP ports (Return = 500,4500)")
    if p:
        argv += ["--ports", p]
    return _start_offline(argv)


def _speed_arg():
    return [] if ask_yes("Run the 5 MB speed test on each working combo?") else ["--no-speed"]


def _scope_arg():
    print("\n  Spread:")
    i = pick("Spread", ["one datacenter per city", "one datacenter per region", "every datacenter"], "1")[0]
    return ["--scope", ("city", "region", "all")[i]]


def act_quick():
    best, _ = get_locations()
    argv = ["quick"]
    loc = ask(f"Location nickname or city (Return = Best Location: {best})")
    if loc:
        argv += ["--location", loc]
    print("\n  Protocols:")
    sel = pick("Protocols, e.g. 1,3 (Return = all)", PROTOCOLS, "all", multi=True)
    if len(sel) < len(PROTOCOLS):
        argv += ["--only", ",".join(PROTOCOLS[i] for i in sel)]
    argv += _speed_arg()
    print(dim("  The app connects and disconnects for every test; your connection comes back at the end."))
    return argv if ask_yes("Start?") else None


def act_sweep():
    combos = [f"{p}:{n}" for p, n in get_combos(None)]
    if not combos:
        print(red("  windscribe-cli returned no ports."))
        return None
    print("\n  Combos:")
    sel = pick("Combos to sweep, e.g. 1,5 or 3-6", combos, multi=True)
    argv = ["sweep", "--combo", ",".join(combos[i] for i in sel)] + _scope_arg() + _filter_arg() + _speed_arg()
    args = build_parser().parse_args(argv)
    _, locs = get_locations()
    print("  " + estimate(len(sel) * len(pick_locations(locs, args.scope, args.filter))))
    return argv if ask_yes("Start?") else None


def act_full():
    argv = ["full"]
    top = ask("How many working combos to sweep with", "2")
    if top.isdigit():
        argv += ["--top", top]
    loc = ask("Quick-phase location (Return = Best Location)")
    if loc:
        argv += ["--location", loc]
    argv += _scope_arg() + _filter_arg() + _speed_arg()
    print(dim("  Quick phase first (~36 tests), then the sweep. This takes a while."))
    return argv if ask_yes("Start?") else None


def act_results():
    files = sorted(RESULTS.glob("*.csv"), key=lambda f: f.stat().st_mtime, reverse=True)[:30]
    if not files:
        print(yellow(f"  No results yet in {RESULTS}."))
        return None
    print()
    i = pick("Which one", [f.name for f in files], "1")[0]
    return ["report", str(files[i])]


def act_key():
    if WG_CONF.exists() and not ask_yes(f"A key is already saved at {WG_CONF}. Replace it?", False):
        return None
    setup_wg_key()
    return None


MENU = [
    ("Probe every server directly  (VPN off for ~30 s, then restored)", None),
    ("1", "WireGuard scan", "real handshake on every server x port", act_wg_scan),
    ("2", "IKEv2 scan", "IKE_SA_INIT on UDP 500 and 4500", lambda: act_ike(False)),
    ("3", "IKEv2 deep scan", "+ IKE_AUTH: does the certificate reply get back?", lambda: act_ike(True)),
    ("Connect through the app  (real tunnel: latency and speed, slow)", None),
    ("4", "Quick", "every protocol:port on one location", act_quick),
    ("5", "Sweep", "chosen protocol:port on every city", act_sweep),
    ("6", "Full", "quick, then sweep the best combos", act_full),
    ("", None),
    ("7", "Results", "open an earlier CSV", act_results),
    ("8", "WireGuard key", "save the key the WireGuard scan needs", act_key),
    ("9", "Self-test", "check the built-in crypto", lambda: ["selftest"]),
    ("0", "Quit", "", None),
]


def draw_menu():
    if COLOR:
        print("\x1b[2J\x1b[H", end="")
    print(f"\n  {bold('wstest')}  {dim('Windscribe protocol and server tester')}")
    if not os.access(CLI, os.X_OK):
        print(red(f"  windscribe-cli not found at {CLI}: install the Windscribe app or set WINDSCRIBE_CLI."))
    else:
        st = status()
        bits = [st.get("Connection", "unknown")]
        if st.get("Protocol"):
            bits.append(st["Protocol"])
        if st.get("Firewall"):
            bits.append(f"firewall {st['Firewall']}")
        print(f"  VPN: {' · '.join(bits)}")
    print(f"  WireGuard key: {green('saved') if WG_CONF.exists() else yellow('missing (option 8)')}")
    for item in MENU:
        if len(item) == 2:
            print(f"\n  {dim(item[0])}" if item[0] else "")
        else:
            key, name, desc, _ = item
            print(f"   {cyan(key)}  {name:<17}{dim(desc)}")


def run_from_menu(argv):
    print(dim(f"\n  $ python3 {Path(sys.argv[0]).name} {shlex.join(argv)}\n"))
    try:
        dispatch(argv)
    except SystemExit as e:
        if e.code not in (None, 0):
            print(red(f"  {e.code}"))
    except KeyboardInterrupt:
        print("\n  Interrupted.")
    finally:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)


def menu():
    actions = {item[0]: item[3] for item in MENU if len(item) == 4}
    while True:
        draw_menu()
        try:
            choice = input(f"\n  {bold('Choose')} {dim('[0-9]')}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if choice in ("0", "q", "quit", "exit"):
            return
        action = actions.get(choice)
        if not action:
            continue
        try:
            argv = action()
            if argv:
                run_from_menu(argv)
            input(dim("\n  Return = back to the menu "))
        except (EOFError, KeyboardInterrupt):
            print(dim("\n  Cancelled."))
            time.sleep(0.6)
        except SystemExit as e:
            print(red(f"  {e.code}"))
            input(dim("\n  Return = back to the menu "))


def main():
    if len(sys.argv) == 1:
        if not sys.stdin.isatty():
            sys.exit(__doc__)
        return menu()
    dispatch(sys.argv[1:])


if __name__ == "__main__":
    main()
