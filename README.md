# p2ptun: serverless WireGuard access to your LAN through an ESP32

> Also in this repository, each a separate ESP32 firmware:
> * [**Sentinel**](sentinel/README.md) watches your network for attacks, alerts your phone and answers questions
>   from an AI assistant.
> * [**Gatekeeper**](gatekeeper/README.md) is a real button that a person must press before an AI agent may do
>   something risky.
> * [**Sniffer**](sniffer/README.md) shows the Wi-Fi and Bluetooth LE devices nearby and feeds Wireshark.

Plug an ESP32 into a network you own and reach that LAN from anywhere over a **direct,
peer-to-peer WireGuard tunnel**, from **Windows, macOS, Linux, Android or iOS** using the official
WireGuard apps. You don't run a server or hold a cloud account. A small **web UI on the device**
controls who may connect, and can cut off any active connection instantly.

```
  laptop / phone                 public Nostr relays                 ESP32 at home / lab
 ┌──────────────┐   encrypted    ┌───────────────┐   encrypted     ┌──────────────────┐
 │ web client / │──"knock"──────►│ dumb mailbox  │───────────────► │ web UI: allow /  │
 │ p2ptun.py    │◄──────"ack"────│ (sees only    │◄────────────────│ block / delete   │
 │ + WireGuard  │                │  ciphertext)  │                 │ WireGuard + NAPT │──► 192.168.1.0/24
 └──────┬───────┘                └───────────────┘                 └────────┬─────────┘
        └══════ WireGuard, direct UDP (router port mapping or NAT hole punching) ══════┘
```

* **Tunnel:** WireGuard (Noise IK, ChaCha20-Poly1305), up to 8 authorized clients. Traffic is
  source-NATed onto the ESP32's LAN, so LAN devices need no configuration.
* **Rendezvous without a server:** both sides learn their public `ip:port` via STUN, then swap it
  through public **Nostr relays**, end-to-end encrypted with keys derived from the WireGuard keys.
  Relays never see tunnel traffic, keys or plaintext endpoints. See [docs/PROTOCOL.md](docs/PROTOCOL.md).
* **Reachable from phones too:** the device asks your router to forward its WireGuard port
  (NAT-PMP / UPnP-IGD, verified against STUN), or you set a manual endpoint. The stock WireGuard
  app on any OS can then dial it directly, even from carrier networks where hole punching fails.
  If your provider puts IPv4 behind carrier-grade NAT, the tunnel runs over **IPv6** when both networks have it.
* **Survives address changes:** give the device a name from any dynamic DNS service (many are free), and it keeps the
  name pointed at your home. Clients import their config once. Without a name, the browser client tells you when to
  import again.
* **New Wi-Fi without a login:** changed your router? Press BOOT three times and enter the new Wi-Fi settings. Keys,
  clients and rules stay. If the new network can't be joined, the device goes back to the old one by itself.
* **One-scan pairing:** in the device UI press **Invite a device**, scan the QR code with the
  phone (or open the link on a computer) and tap **Pair**. The key is created on that device and
  authorized automatically with the access rules and expiry you chose. Invites are single-use,
  valid for 15 minutes, and travel only in the URL `#fragment` (never sent to the web server).
* **Web UI** (served by the ESP32): authorize a client by pasting its public key, see who is
  connected (endpoint, last seen), **Block** (cuts the live session and refuses reconnects) or
  **Delete** a peer, and change the admin password, relays and endpoint override.
* **Per-peer access rules:** limit each client to what it needs, e.g. `tcp:192.168.1.20:22` (SSH
  to one host) or `lan:80-443`. Rules are enforced on the ESP32 for every packet leaving the
  tunnel, edits apply to live sessions immediately, and dropped packets are counted per peer.
  Peers can never reach each other.
* **Expiring access:** give a guest 1 h, 8 h, 24 h, 7 days or 30 days. When it runs out the device
  blocks the peer, cuts its session and ignores its knocks.
* **Wake-on-LAN:** save the machines on the device's LAN (name + MAC) and wake them from the UI,
  from anywhere through the tunnel.
* **Traffic per peer:** bytes in and out for every connected client, next to its status.
* **Admin UI lockdown:** optionally make the web UI reachable *only* through the tunnel, so nobody
  on the LAN can even see the login page. It can only be enabled from inside the tunnel, so you
  can't lock yourself out.
* **mDNS:** on the LAN the device answers at `http://p2ptun.local/`.
* **Security event log:** admin logins (with source IP), failed logins and lockouts, accepted or
  rejected knocks, peer changes and expiries, all shown in the UI.
* **Browser client** (`web/`, static page, no install, can be added to the home screen): creates the
  key on the phone or computer, pairs from an invite, does the encrypted knock from the browser and
  gives you a ready `p2ptun.conf` (download or QR code) for the WireGuard app.

## Supported clients

| Platform | How | Notes |
|---|---|---|
| **Android, iOS / iPadOS** | Browser client → *Download p2ptun.conf* → import in the WireGuard app | Needs the device to be directly reachable (router mapping or manual endpoint), which is the default when UPnP/NAT-PMP is on |
| **Windows, macOS** | Browser client, or `p2ptun.py resolve -o p2ptun.conf` → import in the WireGuard app | `resolve` also hole-punches when the device has no router mapping |
| **Linux** | `sudo p2ptun.py up` (all-in-one: knock, hole punch, interface, re-knock), or either of the above with `wg-quick` | |

The reachability panel in the device UI tells you which case you're in.

## Security model

| Threat | Mitigation |
|---|---|
| Someone on the internet connects | Only WireGuard keys authorized in the UI can complete a handshake. The device never answers knocks it can't decrypt with an enabled peer's key. |
| Relay operator snoops or tampers | Signaling is ChaCha20-Poly1305 with an X25519-derived key, so the relay only sees ciphertext. Clients use a fresh Nostr identity per knock. |
| Replayed knock | Per-peer strictly increasing timestamps with ±120 s skew (the device syncs SNTP), plus a nonce echoed in the ack. |
| Revoked client keeps its tunnel | Block/Delete/expiry removes the peer from WireGuard and zeroes its session keys immediately. |
| Authorized client reaches too much | Per-peer allowlist (protocol, address/CIDR, port range) checked on every decrypted packet before it enters the IP stack. The default is deny once any rule is set. Peer-to-peer forwarding is never allowed. |
| Client spoofs another source address | The cryptokey routing check verifies each packet's **source** against the peer's tunnel address. Upstream checked the destination, which is fixed in the vendored copy (see `PATCHES.md`). |
| Untrusted LAN (guest Wi-Fi, shared office) | Optional admin UI lockdown: every route answers 403 unless the client comes through the tunnel. |
| Web UI attacks | PBKDF2-SHA256 password hash, lockout per address after 5 wrong tries (with a limit for all addresses together), random 256-bit `HttpOnly; SameSite=Strict` session cookie, JSON-only POST (CSRF), strict CSP, `X-Frame-Options: DENY`, no external resources, all output via `textContent`. |
| Router port mapping exposes the device | Only the WireGuard UDP port is mapped. WireGuard silently drops anything not authenticated by an authorized key, and the web UI is never mapped. UPnP/NAT-PMP is spoken only with the default gateway, and a mapping is advertised only when its external IP matches what STUN sees. A fake answer can at worst give a wrong port, so clients fail to connect but are never redirected to another host. WireGuard authentication still applies either way. Turn it off with `CONFIG_P2PTUN_PORTMAP`. |
| The public IPv6 address exposes the device | Every incoming IPv6 packet is dropped before it reaches a service, except ICMPv6, the WireGuard port and replies to the device's own connections. The web UI can't be opened over IPv6. |
| The DNS name's password or token leaks | It goes only to the update URL you chose, over HTTPS with a verified certificate and without following redirects. It is never logged or shown again, a changed URL or user name needs it entered again, and a factory reset erases it. Someone who has it could point the name elsewhere, which stops connections but can't redirect them: WireGuard checks the device's key. The name itself is public and reveals your home address. |
| Wi-Fi recovery is misused | It starts only with three presses of the button on the device, never over the network. Its Wi-Fi is WPA2 with the device's own random recovery code, closes after 10 minutes, and its page can change the Wi-Fi settings and nothing else. It shows no keys, clients or passwords. |
| Browser client key theft | The key is created and kept in the browser (optional passphrase: PBKDF2-SHA256 310k + AES-GCM). The page loads no third-party code, and its CSP allows only `wss:` connections (relays). It also makes a WebRTC STUN request to Google/Cloudflare to learn the network's public IP, so those servers see that IP. Host it on its **own origin**: every `<user>.github.io/*` Pages site shares one origin, and so one `localStorage`. |
| Invite link leaks | An invite is single-use, valid 15 minutes, RAM-only and created only by a logged-in admin. Its secret travels in the URL `#fragment`, which browsers never send to the web server, and the client strips it from the address bar. Every pairing is logged, and the admin can revoke a pending invite or block the resulting peer. |
| Event log flooded by replays | Knocks are de-duplicated on their encrypted content, rejected knocks are coalesced per peer per minute, and knock traffic has its own ring, so it can't evict login or admin events. |
| Unconfigured device hijacked | The setup AP is WPA2 with a random password that is shown only on the serial console. |
| Weak keys at first boot | Keys are generated with the bootloader entropy source enabled (the ESP32 RNG is only a true RNG while RF or that source is on). |
| Device stolen | Enable **Secure Boot v2 + Flash Encryption + NVS encryption** for production (lines in `firmware/sdkconfig.defaults`). Hold BOOT for 5 s while it runs to wipe all keys and settings. Without flash encryption, someone who has the device can read everything on it, including the Wi-Fi password. |

**Use it only on networks you own or are authorized to access.** A device like this is a bridge
into the LAN it sits on.

Known limits, by design (keeping it simple):
* No relay fallback. Without a router mapping (UPnP/NAT-PMP off, double NAT) and without IPv6 on both
  networks, phones usually can't connect, and the desktop client's hole punching fails if **both** sides are behind
  symmetric / carrier-grade NAT. One cone-NAT side (most home routers) is enough for hole punching.
* Throughput is a few Mbps (software crypto on a 240 MHz MCU). That's fine for SSH, web UIs, RDP
  and IoT, but not for bulk transfer.
* The admin UI is plain HTTP. Reach it over the tunnel (`http://10.77.0.1/`, encrypted by
  WireGuard) or from a trusted LAN.
* Only IPv4 addresses on the LAN can be reached. The tunnel itself can run over IPv6.

## Quick start

**Step by step, with requirements, updates, resets and troubleshooting: [the guide](https://dmdhrumilmistry.github.io/esp32/docs/).**

### 1. Flash the ESP32

#### With the installer (Windows, macOS, Linux)

Download it from the [latest release](https://github.com/dmdhrumilmistry/esp32/releases/latest), connect the
board with a USB **data** cable and run it. On boards with two USB ports, use the one for programming
(marked `PROG` on the Edgehax S3-PRO).

| System | File |
|---|---|
| Windows | `esp32-installer-windows-x64.exe` |
| macOS, Apple silicon / Intel | `esp32-installer-macos-arm64` / `esp32-installer-macos-x64` |
| Linux, x86-64 / ARM64 | `esp32-installer-linux-x64` / `esp32-installer-linux-arm64` |

On macOS and Linux, download it in a terminal (with your system's file name):

```bash
curl -fLO https://github.com/dmdhrumilmistry/esp32/releases/latest/download/esp32-installer-macos-arm64
chmod +x esp32-installer-macos-arm64 && ./esp32-installer-macos-arm64
```

It asks what to install, detects the chip (ESP32 or ESP32-S3), downloads the matching firmware, checks and
writes it, and then shows the setup Wi-Fi and its password. **First installation** erases saved settings;
**Update** keeps them. With Rust installed you can also run it from this repository:
`cd installer && cargo run --release`. See `--help` for unattended use and for flashing a local image.

The ESP32-S3 images are tested on a board with 16 MB flash, through its built-in USB port.

#### From source (ESP-IDF v5.1–5.x)

```bash
cd firmware
idf.py set-target esp32        # or esp32s3
idf.py build flash monitor
```

Any ESP32 with 4 MB flash works. Boards with PSRAM give more headroom for the relay TLS connections.

### 2. First-time setup

The serial monitor prints something like:

```
W wifi:  SETUP MODE
W wifi:   Wi-Fi:    p2ptun-setup-3fa2
W wifi:   Password: k7xq2mvh9tnp
W wifi:   Open:     http://192.168.4.1/
```

Join that Wi-Fi, open the page, enter your Wi-Fi credentials and an admin password. The device
reboots onto your network. Open `http://p2ptun.local/` (or `http://<device-ip>/`) and log in.

**To change the Wi-Fi later**, use *Settings → Wi-Fi* in the device UI. If you can't reach it any more, because the
router or its password changed:

1. Press BOOT three times within 3 seconds. The device restarts and opens the Wi-Fi `p2ptun-setup-xxxx`.
2. Join it with the **recovery code** and open `http://192.168.4.1/`. The code is the setup password from above. It
   stays the same, *Settings → Show recovery code* shows it, and so does the serial monitor. Write it down.
   [Where to find it](https://dmdhrumilmistry.github.io/esp32/docs/#code), also without a login.
3. Enter the new network. No login is needed, and nothing else changes. If the device can't join within a minute, it
   opens this page again.

A device installed before this feature existed gets its recovery code when it is updated.

### 3. Connect a phone or any computer (one scan)

Invite links open the browser client at <https://dmdhrumilmistry.github.io/esp32/>. To host your own, fork this repo and
enable GitHub Pages (*Settings → Pages → Source: GitHub Actions*; the `web-client` workflow publishes `web/`), or host
`web/` anywhere. Then set its URL in the device UI under *Settings → Browser client URL*.

1. In the **device** web UI: **Invite a device** → name it (optionally restrict access / set an
   expiry) → **Create invite**. A QR code appears.
2. On the phone, scan it with the camera (on a computer, open the link) and tap **Pair**.
3. Tap **Connect**, then **Download p2ptun.conf** and import it in the WireGuard app
   (instructions for each OS are on the page). From a laptop you can instead scan the shown QR code
   with the phone's WireGuard app. You can then reach `10.77.0.1` and the LAN behind it.

Keep the page on the home screen. If the tunnel doesn't connect on another network, turn WireGuard on, open the page and
tap **Connect**: the device then opens its router's firewall for you. The page says whether anything has to be imported.

**So that a new home address doesn't need a new import** (recommended, do it before you add clients):

1. Get a name from a dynamic DNS service, for example [deSEC](https://desec.io), [dynv6](https://dynv6.com),
   [DuckDNS](https://www.duckdns.org), [Dynu](https://www.dynu.com) or [No-IP](https://www.noip.com). If your provider
   uses carrier-grade NAT, it must support IPv6 (AAAA records).
2. In the device UI under *Settings → Fixed name*, choose the service and enter the name and its password or token.
   The status changes to "up to date". The guide has the steps for
   [DuckDNS](https://dmdhrumilmistry.github.io/esp32/docs/#duckdns) and for
   [any DynDNS2 service](https://dmdhrumilmistry.github.io/esp32/docs/#dyndns2).
3. Clients that already have a config: tap **Connect** once more and import the new one. From then on, after an
   address change, turn WireGuard off and on. The apps look the name up only when the tunnel starts.

Any other service works too: choose *Another service* and enter its update URL. Most speak the **DynDNS2** protocol, so
that's usually `https://<server>/nic/update?hostname={host}&myip={ips}` with a user name and password. The
placeholders are `{host}`, `{label}` (first part of the name), `{token}`, `{ipv4}`, `{ipv6}` and `{ips}` (both). A
parameter without a value is left out, or sent as `x` if you write `{ipv4|x}`.

Prefer copy/paste? The device UI also has **Authorize a client by public key**: paste the key the
browser client (or `p2ptun.py genkey`) shows, and paste the JSON the device returns back into the client.

### 4. Desktop alternative: Python client

```bash
cd client && pip install -r requirements.txt
python3 p2ptun.py pair 'https://…/esp32/#p2ptun=…'   # easiest: an invite link from the device UI
# or: python3 p2ptun.py genkey  → authorize the key in the device UI → python3 p2ptun.py join '<json>'

sudo python3 p2ptun.py up           # Linux: knock + hole punch + interface, stays connected
# [p2ptun] my public endpoint 203.0.113.9:40001 (LAN 10.0.0.5:51821)
# [p2ptun] device answered: 198.51.100.20:51820 via router port mapping → using 198.51.100.20:51820
# [p2ptun] connected ✔  try: ping 10.77.0.1
ssh pi@192.168.1.20                 # any host on the ESP32's LAN

python3 p2ptun.py resolve -o p2ptun.conf   # Windows/macOS: write a config for the WireGuard app
```

On the device's own network, `up` and `resolve` use its LAN address and leave the LAN out of the tunnel. Such a
config works only there. Add `--away` to `resolve` to prepare one for use elsewhere.

If the client's own LAN uses the same subnet as the device's LAN (both `192.168.1.0/24`, for example), the routes clash.
Connect from another network or renumber one side.

## Repository layout

```
firmware/                      ESP-IDF project
  main/p2p_tunnel.c            WireGuard netif, NAPT to LAN, STUN on the WireGuard socket
  main/p2p_signal.c            Nostr relay client, knock/ack handling, replay protection
  main/p2p_crypto.c            BIP-340 Schnorr, Nostr events, signaling envelope (portable, host-tested)
  main/p2p_stun.c              STUN Binding client (portable, host-tested)
  main/p2p_portmap*.c          NAT-PMP / UPnP-IGD port mapping + reachability (protocol code host-tested)
  main/p2p_ddns*.c             keeps a DNS name pointed at the device, any DynDNS2/HTTPS service (rules host-tested)
  main/p2p_button.c            BOOT button: Wi-Fi recovery and factory reset (portable, host-tested)
  main/p2p_acl.c               per-peer access rules: parser + packet matcher (portable, host-tested)
  main/p2p_events.c            in-RAM security event log (admin events kept apart from knock traffic)
  main/p2p_invites.c           one-scan pairing invites (single-use, 15 min, RAM only)
  main/p2p_wol.c               Wake-on-LAN magic packets (portable, host-tested)
  main/p2p_web.c, www/         web UI + JSON API
  main/p2p_auth.c              password hashing and sessions
  main/p2p_guess.c             limits on password guessing (portable, host-tested)
  components/esp_wireguard/    vendored trombik/esp_wireguard (BSD-3) + small patch, see PATCHES.md
installer/                     Rust installer for Windows, macOS and Linux
client/p2ptun.py               desktop CLI client (genkey / join / up / resolve)
web/                           browser client for any OS: index.html, app.js, p2ptun-proto.js (no deps)
web/docs/                      user guide, published next to the client on GitHub Pages
docs/PROTOCOL.md               wire protocol and design
docs/design/                   design notes for larger changes
tests/                         C / Python / JS interop, libsecp256k1, UPnP fixtures, end-to-end rendezvous
```

## Tests

```bash
sudo apt install libmbedtls-dev     # and Node.js 22+ for the web client tests
pip install -r client/requirements.txt -r tests/requirements.txt
make -C tests/host && python3 -m unittest discover -s tests -v
```

The firmware's crypto and STUN code is compiled for the host and checked against:
* official BIP-340 test vectors, plus byte-for-byte equality with **libsecp256k1** on random inputs,
* the Python client (envelope both directions, tamper and wrong-key rejection, STUN parsing),
* the **browser client** (run under Node): X25519 (WebCrypto and fallback), ChaCha20-Poly1305 vs
  `cryptography`, Schnorr vs libsecp256k1, envelopes both ways with the C code, config parsing,
* per-peer access rules against crafted IPv4 packets (ports, CIDRs, ICMP, IP options, fragments,
  malformed headers, IPv6) and the rule parser's error handling,
* NAT-PMP packets and UPnP-IGD parsing with fixtures from real routers (miniupnpd, FRITZ!Box-style,
  chunked HTTP, hostile descriptions),
* **end-to-end rendezvous** for both the Python and the browser client: real client code ↔ a local
  Nostr relay that verifies signatures ↔ a simulated device whose crypto runs through the
  firmware's C code,
* the desktop client's `up` loop (sleep, network changes, failed knocks) with simulated tools.

`tests/test_emulator.py` boots the real firmware in QEMU, connects a WireGuard client, reaches the LAN
through the tunnel, and attacks it: replayed packets, stalled and oversized requests, deeply nested JSON,
password guessing. It also changes the network's IPv6 prefix and checks that the DNS name follows, and changes the
Wi-Fi settings with and without a login. Its docstring has the build steps, and a run takes about 6 minutes. QEMU has no Wi-Fi
radio and no internet, so Wi-Fi, relays, STUN and port mapping must be checked on a real board.

## Why Nostr + WireGuard and not WebRTC?

WebRTC would need ICE, DTLS and SCTP on the microcontroller, and a browser data channel still
can't carry IP packets for your OS. WireGuard already gives authenticated, encrypted, roaming
UDP. The only missing piece was swapping endpoints, and a 300-byte encrypted message over a
public Nostr relay covers that with no server of your own.

Possible next steps: a TURN-style relay fallback for symmetric NAT, HTTPS for the admin UI, IPv6 endpoints.
