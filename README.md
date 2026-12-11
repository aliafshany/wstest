# wstest

Finds which Windscribe protocols, ports and servers get through the network you are on, right now.
It is built for filtered networks, where the answer changes by the hour.

One Python file, standard library only. All crypto is implemented in the file itself, in pure Python.

```sh
python3 wstest.py           # menu: pick a number, answer a couple of questions
python3 wstest.py --help    # the same things as commands
```

## Requirements

- macOS with the Windscribe app installed and logged in. The script reads the app's server cache
  (`~/Library/Preferences/com.windscribe.Windscribe2.plist`) and drives `windscribe-cli`.
- Python 3.8 or later. The `/usr/bin/python3` from Apple's Command Line Tools works.
- For the WireGuard scan only: one config from Windscribe's WireGuard config generator. Only its
  `PrivateKey` is used. Menu option 8 saves it to `~/.config/wstest/wg.conf` (mode 600).

No IKEv2 username or password is needed for anything.

## What it does

| Menu | Command | What | Time |
|---|---|---|---|
| 1 | `scan` | Real WireGuard/AmneziaWG handshake to every server x port | ~30 s |
| 2 | `ike` | IKEv2 `IKE_SA_INIT` to every server on UDP 500 and 4500 | ~10 s |
| 3 | `ike --auth` | The same, then `IKE_AUTH`: does the server's large certificate reply get back? | ~20 s |
| 4 | `quick` | Connect through the app with every protocol:port on one location | 10-20 min |
| 5 | `sweep --combo udp:443,...` | The chosen protocol:port combos on one datacenter per city | varies |
| 6 | `full` | `quick`, then `sweep` with the best combos it found | long |
| 7 | `report <csv>` | Print an earlier result | |
| 9 | `selftest` | Check the built-in crypto against published test vectors | 1 s |

The menu prints the equivalent command before it runs anything.

Scans 1-3 send packets straight to the servers. They take the VPN down for the run and then reconnect
to the location you were on (`--no-restore` stays disconnected). `--keep-vpn` probes through the
tunnel instead, which only tells you that the probe itself works. `--filter 'Germany|Turkey'` limits
any command to some locations.

## How the probes work

### WireGuard: `scan`

A WireGuard server stays silent unless it receives a valid handshake initiation from a key it knows.
The script builds a real Noise_IKpsk2 initiation for each server's public key: X25519,
ChaCha20-Poly1305 and BLAKE2s, with your key. It wraps it in the AmneziaWG framing that the app uses:
header ranges, S1/S2 padding, junk packets and I-packets, all taken from the app's own presets
(`--preset plain|A|B|...`, default: the app's preset for Iran). A handshake response means that UDP
to that ip:port works and that DPI let the handshake through. It does not prove that data flows
afterwards.

### IKEv2: `ike`

The script sends `IKE_SA_INIT` to each server's IKEv2 address (the `ip` its hostname resolves to) on
UDP 500 and on 4500. On 4500 it adds the 4-byte non-ESP marker (NAT-T). Proposal 1 matches
Windscribe's macOS profile: AES-256-GCM, PRF-HMAC-SHA256, ECP384. Two fallback proposals add
AES-GCM-128, ChaCha20-Poly1305, AES-CBC, ECP256/521, MODP2048 and Curve25519.

### IKEv2 deep: `ike --auth`

After `IKE_SA_INIT`, the script goes one step further:

1. ECDH, then the key schedule from RFC 7296 2.14.
2. An encrypted `IKE_AUTH` with a random identity and **no AUTH payload**. This is how an
   EAP-MSCHAPv2 login starts, before any password is involved.
3. The NAT-detection source hash is wrong on purpose, so the exchange moves to UDP 4500, as it does
   for real clients behind NAT.
4. The server answers with its certificate chain, AUTH and an EAP challenge: about 5.5 kB in 5 IKE
   fragments (RFC 7383). The script decrypts the reply to confirm what it holds, then stops. The
   half-open SA times out on the server.

That burst of large fragments is what DPI and broken-MTU paths tend to kill. `auth eap` is therefore a
much stronger signal than an `IKE_SA_INIT` answer alone.

### Connect tests: `quick`, `sweep`, `full`

These go through `windscribe-cli`. Each test connects, then checks that the app really uses the
requested protocol:port (if not, the result is `FALLBACK`). Then it sends three requests to
`generate_204` and runs an optional 5 MB download.

## Reading the results

CSV files go to `results/` next to the script.

| Column | Value | Meaning |
|---|---|---|
| `reply` (scan) | `response` / `cookie` | The WireGuard server answered (cookie: it is under load, still reachable) |
| `reply` (ike) | `init` | Full `IKE_SA_INIT` answer |
| | `cookie` | The server is busy and asked for a cookie. Still reachable |
| | `badke` | The server wants another DH group. Still reachable |
| | `noprop` | The server accepted none of the proposals |
| `auth` (ike --auth) | `eap` | The whole `IKE_AUTH` reply came back, with an EAP challenge inside |
| | `frag a/b` | Only a of b fragments arrived: large packets die on this path |
| | `silent` | `IKE_AUTH` went out and nothing came back |
| | `n24`, ... | The server answered with an error notify. The path still works |
| `verdict` (connect) | `OK` `PARTIAL` `NO-NET` `FALLBACK` `TIMEOUT` `FAIL` | Best to worst |

## Notes

- If the Windscribe firewall stays on while disconnected, it can block the probes. The script warns.
- RTTs in `ike --auth` can be a few ms high: the ECDH for each server runs in the receive loop
  (about 4 ms per ECP384 operation in pure Python).
- `selftest` checks the crypto against RFC 7748 (X25519), RFC 8439 (ChaCha20-Poly1305), FIPS-197
  (AES) and the GCM spec. It also checks every curve's generator and the Jacobian/affine agreement.

## Router tools: Windscribe AmneziaWG on OpenWrt + passwall2

The `router-*.sh` scripts run on the Mac. Each one copies a script from `router-awg/` to the router
over ssh and runs it there. The target is an OpenWrt 24.10 router (ipq40xx, arm_cortex-a7) running
passwall2, reachable with `ssh google` (an alias in `~/.ssh/config`). Every script keeps a backup of
the configs it changes and leaves the active passwall2 node alone, unless noted.

| Script | What |
|---|---|
| `router-awg-test.sh` | Temporary test: wireproxy-awg to Windscribe over UDP 80/53/123/65142, then a speed test. Removes everything afterwards |
| `router-awg-install.sh [install\|uninstall]` | wireproxy-awg v1.0.18 (sha256-pinned) as a procd service: SOCKS5 on `127.0.0.1:25344`, plus a passwall2 node. The server IP stays direct |
| `router-awg-switch.sh <wg.conf> [--port 80] [--preset H] [--dry-run]` | Point that node at another server, using a config from Windscribe's WireGuard generator. Rolls back if the test fails |
| `router-kawg-test.sh` | Temporary speed test: kernel AmneziaWG against wireproxy |
| `router-kawg-install.sh [install\|verify\|uninstall]` | Kernel AmneziaWG (awg-openwrt, sha256-pinned) as interface `awg0`, plus a passwall2 `_iface` node. wireproxy stays installed as a stopped fallback |
| `router-kawg-switch.sh <wg.conf> ["name"]` | Move `awg0` to another server, live, without taking the interface down. Only for the same key, checked by hash: the keys never leave the Mac |
| `router-tune.sh [apply\|revert\|status]` | TCP BBR and larger socket buffers, with before and after speed tests |

`router-awg/mkconf.py` converts a Windscribe WireGuard config to the wireproxy-awg format. It takes
the AmneziaWG values from the app's own presets, through `wstest.py`.

The keys live in three files: `router-awg/tpl.conf` (wireproxy), `router-awg/kawg.conf`
(`awg setconf` format) and `router-awg/kawg-uci.sh` (the uci commands that build `awg0`). If you only
have the `.example` versions, copy each to its real name and fill in your config's values. Keep the
real files out of git.

Before using the scripts on another router, change these to match it:

- the ssh alias `google`
- the passwall2 section ids: `WTcfD2e4` (global section and `psw2_WTcfD2e4_IranBypass` set) and
  `GAEhlWpO` (the node that uninstall falls back to)
- the `IranBypass` shunt rule
- the package suffix in `kawg-install.sh`, if the router is not ipq40xx
- the tunnel address in `kawg-test.sh`: your config's `Address`

## Split tunnelling: `splitgen.py`

`splitgen.py` takes a preferences export from the Windscribe app (Preferences > Export) and writes a
new file to import. Windscribe must be disconnected to import it. The new file has:

- **exclusive split tunnelling:** Iran IPv4 prefixes, plus the hostnames from `data/split-plan.json`,
  bypass the VPN.
- **split DNS:** every Shadowrocket `DIRECT` domain resolves through an Iranian resolver (TCI
  `217.218.127.127` by default). Everything else uses `--upstream1`.

The caps come from Windscribe's source: 4096 IP routes, 50 hostnames and 1024 split-DNS names.

## Data

| File | What |
|---|---|
| `data/text-ir.txt` | Iran IPv4 prefixes |
| `data/ripe-ir.json` | RIPEstat country-resource-list for IR |
| `data/text-arvancloud.txt` | ArvanCloud prefixes |
| `data/cf-v4.txt` | Cloudflare IPv4 ranges |
| `data/ir.txt` | Iran domain list (geosite `domain:` format) |
| `data/split-plan.json` | The prefixes and hostnames that `splitgen.py` adds |
