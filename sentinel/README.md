# Sentinel: a network guard for ESP32

Plug a bare ESP32 into any USB charger. It watches your Wi-Fi and local network, sends an alert to your
phone when something looks wrong, and lets an AI assistant answer questions about what it saw. It needs
no extra parts, no server and no account.

It is a separate project from [p2ptun](../README.md): flash one or the other onto a board.

| It notices | How |
|---|---|
| **Wi-Fi deauth attacks** (devices being kicked off) | listens to management frames on your network's channel |
| **Fake copies of your Wi-Fi** ("evil twins") | scans for your network's name without encryption, or on unknown hardware |
| **New devices** | watches ARP and scans the network every 5 minutes |
| **Router impersonation** (ARP spoofing) | another device claims the router's address |
| **Someone snooping around** | fake SSH and Telnet ports that nobody has a reason to touch |
| **Tampering with Sentinel itself** | reports logins, password guessing, changed settings and restarts |

## Quick start

The easiest way, on Windows, macOS or Linux, is the installer: see [Flash the ESP32](../README.md#1-flash-the-esp32).
To build it yourself, with ESP-IDF 5.1 to 5.x and an ESP32 with 4 MB flash:

```bash
cd sentinel
idf.py set-target esp32        # or esp32s3
idf.py build flash monitor
```

1. The serial monitor prints the name and password of a setup Wi-Fi. Join it, open `http://192.168.4.1/`,
   then enter your 2.4 GHz Wi-Fi and choose an admin password.
2. Open `http://sentinel.local/` and log in. For the first 10 minutes Sentinel trusts every device and
   access point it finds, so review the device list afterwards.
3. Under **Alerts on your phone**, create a private [ntfy](https://ntfy.sh) address and subscribe to it in
   the ntfy app. Slack and Discord webhooks work too.

Hold BOOT for 5 seconds while it runs to erase everything.

## Ask an AI

Sentinel contains a small [MCP](https://modelcontextprotocol.io) server. Under **Ask an AI about your
network**, create a token and run the command it shows:

```bash
claude mcp add --transport http sentinel http://sentinel.local/mcp --header "Authorization: Bearer <token>"
```

Then ask things like *"Did anything suspicious happen on my network today?"* or *"Which devices haven't I
reviewed, and what might they be?"*

The four tools (`get_security_status`, `list_events`, `list_devices`, `list_wifi_networks`) are read-only,
and the token can't be used to log in. The assistant must run on your network or reach it through a VPN.
What the tools return goes to the AI provider you use.

## Limits

* **2.4 GHz only, one channel at a time.** The ESP32 has no 5 GHz radio, and it hears deauth attacks only
  on the channel it is connected to.
* **Router impersonation** is seen only when it is broadcast or aimed at Sentinel. An attack aimed at one
  other device can stay invisible, because switches and access points don't forward that traffic here.
* **It detects, it doesn't block.** Anyone who can jam the Wi-Fi also delays the alerts until the
  connection is back.
* **The learning period trusts what it sees**, including an intruder who is already there.
* **The web page and the MCP endpoint use plain HTTP.** On an untrusted network, someone in a position to
  intercept traffic can read the password or token.
* **ntfy, Slack or Discord can read the alerts**, which contain local IP and MAC addresses.
* The event log lives in memory and starts empty after a restart. Devices, names and settings are kept.
* Without flash encryption, someone holding the board can read your Wi-Fi password from it. See the end of
  `sdkconfig.defaults` for production hardening.

Use it only on networks you own or are allowed to monitor.

## How it works

`sn_guard.c` sits in front of the network stack and sees each received frame first. Observations go through
a queue to one task that decides what to report. An attacker controls much of this input, so:

* Repeats are muted per source for an hour. Each kind of alert also has an hourly limit, followed by one
  summary, so changing addresses can't flood the log or use up the notifications.
* Network events and events about Sentinel have separate logs and separate notification budgets. Noise on
  the network can't hide a login. Each budget allows 5 messages at once, then one every 10 minutes.
* Reviewed devices and trusted access points are never pushed out of their tables. When the list of 64 devices
  is full, Sentinel says so.
* The router's hardware address is remembered across restarts.
* If the alert address is changed or removed, the old address is told, even after a restart.
* Wrong passwords lock out the address they come from, not the owner.
* The honeypot never parses or stores what a visitor sends.

| File | Purpose |
|---|---|
| `sn_frames`, `sn_detect`, `sn_devices`, `sn_alertq`, `sn_mcp` | parsing and decisions; portable and tested on the host |
| `sn_net`, `sn_guard`, `sn_honeypot` | Wi-Fi, frame tap, scans, bait ports |
| `sn_alert`, `sn_log`, `sn_store`, `sn_auth` | notifications, events, settings, passwords |
| `sn_report`, `sn_web`, `www/` | JSON views, web interface, MCP endpoint |

## Tests

```bash
sudo apt install libcjson-dev
make -C tests/host && python3 tests/test_core.py     # seconds
```

`tests/test_emulator.py` boots the real firmware in QEMU, injects attack frames into its network, receives
the push notifications over verified HTTPS and queries it with the official MCP client. Its docstring has
the build steps, and a run takes about 3 minutes. QEMU has no Wi-Fi radio, so joining a network, deauth
capture and access point scans must be checked on a real board.
