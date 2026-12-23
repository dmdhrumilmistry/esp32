#!/usr/bin/env python3
"""p2ptun client: connect to an ESP32 p2ptun device peer-to-peer, no server of your own.

  python3 p2ptun.py pair '<invite link>'      # easiest: one-time invite from the device web UI
  python3 p2ptun.py genkey            # create p2ptun.json with a new WireGuard key, print the public key
  python3 p2ptun.py join '<json>'     # paste the config the device's web UI shows after you authorize the key
  sudo python3 p2ptun.py up           # Linux: rendezvous via Nostr, hole-punch, bring up WireGuard, stay connected
  python3 p2ptun.py resolve -o p2ptun.conf   # any OS: rendezvous and write a config for the WireGuard app

Phones (Android/iOS) and any other OS can also use the browser client in web/ (no Python needed).

See ../docs/PROTOCOL.md for how it works.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import p2ptun_proto as proto

try:
    import websockets
except ImportError:  # pragma: no cover
    websockets = None

DEFAULT_STUN = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"]
DEFAULT_PORT = 51821
DEFAULT_IFACE = "p2ptun0"
STALE_S = 180  # WireGuard renews a live session every 2 minutes


def printable(s) -> str:
    """Relays and devices choose some of the text we show: no terminal escape sequences."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(s))


def log(*a):
    print("[p2ptun]", *map(printable, a), flush=True)


def die(msg: str, code: int = 1):
    print(f"error: {printable(msg)}", file=sys.stderr)
    sys.exit(code)

# ---------------------------------------------------------------------------
# config file
# ---------------------------------------------------------------------------

def load_cfg(path: Path) -> dict:
    if not path.exists():
        die(f"{path} not found; run `p2ptun.py genkey` first")
    return json.loads(path.read_text())


def save_cfg(path: Path, cfg: dict):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)  # private key
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, path)


def require_joined(cfg: dict):
    for k in ("private_key", "address", "device", "relays"):
        if k not in cfg:
            die("config incomplete; authorize this key in the device web UI and run `p2ptun.py join '<json>'`")
    # Files written by older versions weren't checked when they were saved.
    cfg["address"], cfg["device"] = proto.check_address(cfg["address"]), proto.check_device(cfg["device"])


def cmd_genkey(args):
    path = Path(args.config)
    cfg = json.loads(path.read_text()) if path.exists() else {}
    if "private_key" in cfg and not args.force:
        log(f"{path} already has a key (use --force to replace it)")
    else:
        cfg["private_key"] = proto.b64(proto.wg_genkey())
        save_cfg(path, cfg)
        log(f"new key written to {path} (mode 600)")
    pub = proto.b64(proto.wg_pubkey(proto.unb64(cfg["private_key"], 32)))
    print("\nPaste this public key into the device web UI → 'Authorize a client':\n")
    print(f"  {pub}\n")


def cmd_join(args):
    path = Path(args.config)
    cfg = load_cfg(path)
    blob = json.loads(args.blob)
    if not isinstance(blob, dict) or not blob.get("relays"):
        die("config has no relays")
    dev, address = proto.check_device(blob.get("device")), proto.check_address(blob.get("address"))
    cfg.update({"name": str(blob.get("name", "")), "address": address, "device": dev, "relays": blob["relays"]})
    save_cfg(path, cfg)
    log(f"joined device {dev['wg_pub'][:12]}… as {address}; LAN routes: {', '.join(dev.get('routes', [])) or 'none'}")
    log("next: sudo python3 p2ptun.py up   (Linux)   or   python3 p2ptun.py resolve   (other OS)")

# ---------------------------------------------------------------------------
# rendezvous over Nostr
# ---------------------------------------------------------------------------

async def exchange(cfg: dict, key: bytes, message: dict, accept, timeout: float, timeout_msg: str):
    """Seal `message` with `key`, send it to the device via all relays, return accept(reply) for the
    first reply that opens with `key` and for which accept() returns non-None (accept may raise)."""
    if websockets is None:
        die("pip install websockets")
    dev = cfg["device"]
    # Fresh throwaway Nostr identity per message: relays can't link sessions to this client.
    while True:
        esk = os.urandom(32)
        try:
            epub = proto.schnorr_pubkey(esk).hex()
            break
        except ValueError:
            continue
    content = proto.envelope_seal(key, json.dumps(message, separators=(",", ":")).encode())
    event = proto.nostr_event(esk, proto.NOSTR_KIND, int(time.time()), dev["nostr_pub"], content)

    loop = asyncio.get_running_loop()
    result: asyncio.Future = loop.create_future()

    async def via(url: str):
        try:
            async with websockets.connect(url, open_timeout=8, close_timeout=2) as ws:
                sub = os.urandom(4).hex()
                await ws.send(json.dumps(["REQ", sub, {"kinds": [proto.NOSTR_KIND], "#p": [epub],
                                                       "since": int(time.time()) - proto.MAX_CLOCK_SKEW}]))
                await ws.send(json.dumps(["EVENT", event]))
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] == "OK" and msg[1] == event["id"] and not msg[2]:
                        log(f"{url} rejected the message: {msg[3] if len(msg) > 3 else ''}")
                    elif msg[0] == "EVENT" and len(msg) == 3:
                        ev = msg[2]
                        if ev.get("kind") != proto.NOSTR_KIND or ev.get("pubkey") != dev["nostr_pub"]:
                            continue
                        try:
                            reply = json.loads(proto.envelope_open(key, ev["content"]))
                        except Exception:
                            continue  # not for us / forged
                        try:
                            value = accept(reply)
                        except Exception as e:
                            if not result.done():
                                result.set_exception(e)
                            return
                        if value is not None and not result.done():
                            result.set_result(value)
                            return
        except Exception as e:  # one relay failing is fine
            log(f"relay {url}: {type(e).__name__}: {e}")

    tasks = [asyncio.create_task(via(u)) for u in cfg["relays"]]
    try:
        return await asyncio.wait_for(result, timeout)
    except asyncio.TimeoutError:
        die(timeout_msg)
    finally:
        for t in tasks:
            t.cancel()


async def rendezvous(cfg: dict, my_ep: str, lan: str | None, timeout: float = 25.0) -> dict:
    priv = proto.unb64(cfg["private_key"], 32)
    key = proto.envelope_key(priv, proto.unb64(cfg["device"]["wg_pub"], 32))
    knock, nonce = proto.make_knock(my_ep, lan)

    def accept(m):
        if m.get("v") != proto.PROTO_VERSION or m.get("t") != "ack" or m.get("n") != nonce:
            return None
        if abs(int(m.get("ts", 0)) - time.time()) > proto.MAX_CLOCK_SKEW:
            return None
        return m
    return await exchange(cfg, key, knock, accept, timeout,
                          "no answer from the device (offline? key not authorized or blocked? clock wrong?)")


async def pair_with(invite: dict, priv: bytes, timeout: float = 25.0) -> dict:
    key = proto.pair_key(invite["secret"])
    nonce = os.urandom(8).hex()
    msg = {"v": proto.PROTO_VERSION, "t": "pair", "ts": int(time.time()), "n": nonce,
           "pub": proto.b64(proto.wg_pubkey(priv))}

    def accept(m):
        if m.get("v") != proto.PROTO_VERSION or m.get("n") != nonce:
            return None
        if abs(int(m.get("ts", 0)) - time.time()) > proto.MAX_CLOCK_SKEW:
            return None
        if m.get("t") == "pair-error":
            raise RuntimeError(f"pairing refused by the device: {m.get('error', 'unknown reason')}")
        if m.get("t") != "paired":
            return None
        return {**m, "address": proto.check_address(m.get("address"))}
    return await exchange(invite["cfg"], key, msg, accept, timeout,
                          "no answer from the device (offline? invite expired or already used?)")


def discover(port: int, stun: list[str]) -> tuple[str, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
    except OSError as e:
        die(f"UDP port {port} busy ({e}); is the tunnel already up? try --port")
    try:
        ip, mport = proto.stun_query(s, stun)
    finally:
        s.close()
    lan = f"{proto.local_ip()}:{port}"
    return f"{ip}:{mport}", lan


def pick_endpoint(ack: dict, my_ep: str, away: bool = False) -> str:
    dev_ep, dev_lan = ack.get("ep") or "", ack.get("lan") or ""
    my_ip = my_ep.rpartition(":")[0]
    # Same public IP as the device => same network; most routers can't hairpin, so use the LAN
    # address. pub_ip comes from the device's STUN (works when ep is a DDNS name, too).
    dev_pub_ip = ack.get("pub_ip") or dev_ep.rpartition(":")[0]
    if dev_lan and my_ip and dev_pub_ip == my_ip and not away:
        log("device is behind the same NAT; using its LAN address")
        proto.parse_endpoint(dev_lan)
        return dev_lan
    if not dev_ep:
        die("device doesn't know a reachable address yet (STUN blocked on its network?)")
    proto.parse_endpoint(dev_ep)
    return dev_ep


def knock(cfg: dict, args, timeout: float = 25.0) -> tuple[str, str, bool]:
    """Returns (endpoint, via, lan): lan = we're on the device's own network and use its LAN address."""
    my_ep, my_lan = discover(args.port, args.stun)
    log(f"my public endpoint {my_ep} (LAN {my_lan})")
    ack = asyncio.run(rendezvous(cfg, my_ep, my_lan, timeout))
    ep = pick_endpoint(ack, my_ep, getattr(args, "away", False))
    via = ack.get("via", "stun")
    how = "router port mapping" if via in ("upnp", "natpmp") else "manual endpoint" if via == "manual" else "hole punching"
    log(f"device answered: {ack.get('ep') or '?'} via {how} → using {ep}")
    return ep, via, ep == ack.get("lan")


def allowed_ips(cfg: dict, lan: bool) -> list[str]:
    """On the device's own network its LAN is reachable directly. Routing it into the tunnel would cut
    this computer off from the LAN, and from the device's own address."""
    dev = cfg["device"]
    return [dev["tunnel_ip"] + "/32"] + ([] if lan else dev["routes"])

# ---------------------------------------------------------------------------
# Linux WireGuard plumbing
# ---------------------------------------------------------------------------

def sh(*argv: str, input: str | None = None, check: bool = True):
    return subprocess.run(argv, input=input, text=True, check=check, capture_output=True)


class Tunnel:
    def __init__(self, cfg: dict, iface: str, port: int):
        self.cfg, self.iface, self.port, self.routes = cfg, iface, port, set()

    def up(self, endpoint: str, lan: bool):
        sh("ip", "link", "add", "dev", self.iface, "type", "wireguard")
        sh("wg", "set", self.iface, "listen-port", str(self.port), "private-key", "/dev/stdin",
           input=self.cfg["private_key"] + "\n")
        self.set_peer(endpoint, lan)
        sh("ip", "address", "add", self.cfg["address"], "dev", self.iface)
        sh("ip", "link", "set", "mtu", "1420", "up", "dev", self.iface)
        self.set_routes(lan)
        log(f"{self.iface} up: {self.cfg['address']} → device {self.cfg['device']['tunnel_ip']}")

    def set_peer(self, endpoint: str, lan: bool):
        sh("wg", "set", self.iface, "peer", self.cfg["device"]["wg_pub"], "endpoint", endpoint,
           "allowed-ips", ",".join(allowed_ips(self.cfg, lan)), "persistent-keepalive", "25")

    def set_routes(self, lan: bool):
        want = set(allowed_ips(self.cfg, lan))
        for net in self.routes - want:
            sh("ip", "route", "del", net, "dev", self.iface, check=False)
        self.routes &= want
        for net in sorted(want - self.routes):
            # "add", not "replace": that would delete this computer's own route to a network with the same addresses.
            r = sh("ip", "route", "add", net, "dev", self.iface, check=False)
            if r.returncode == 0:
                self.routes.add(net)
                log(f"route {net} → {self.iface}")
            else:
                log(f"no route for {net}: this computer already uses these addresses ({r.stderr.strip()})")

    def reknock(self, args):
        """Finds the device again. Our own address may have changed too (sleep, another network)."""
        sh("wg", "set", self.iface, "listen-port", "0")  # frees our port for STUN; 0 = any other port
        try:
            ep, _, lan = knock(self.cfg, args, timeout=15)
        finally:
            sh("wg", "set", self.iface, "listen-port", str(self.port))
        self.set_peer(ep, lan)
        self.set_routes(lan)
        return ep


def wg_down(iface: str):
    if sh("ip", "link", "del", "dev", iface, check=False).returncode == 0:
        log(f"{iface} removed")


def last_handshake(iface: str, peer: str) -> int:
    r = sh("wg", "show", iface, "latest-handshakes", check=False)
    for line in r.stdout.splitlines():
        k, _, v = line.partition("\t")
        if k == peer:
            return int(v or 0)
    return 0


def cmd_up(args):
    if not sys.platform.startswith("linux"):
        die("`up` manages a Linux WireGuard interface; on other systems use `resolve`")
    if os.geteuid() != 0:
        die("run as root (sudo) to create the WireGuard interface")
    for tool in ("wg", "ip"):
        if not shutil.which(tool):
            die(f"`{tool}` not found (install wireguard-tools / iproute2)")
    cfg = load_cfg(Path(args.config))
    require_joined(cfg)
    dev_pub = cfg["device"]["wg_pub"]

    stop = False

    def on_sig(*_):
        nonlocal stop
        stop = True

    wg_down(args.iface)  # left over from a crash; it would keep the port busy
    ep, _, lan = knock(cfg, args)
    signal.signal(signal.SIGINT, on_sig)
    signal.signal(signal.SIGTERM, on_sig)
    tunnel = Tunnel(cfg, args.iface, args.port)
    started, connected, last_knock = time.time(), False, time.time()
    try:
        tunnel.up(ep, lan)
        while not stop:
            time.sleep(2)
            hs = last_handshake(args.iface, dev_pub)
            age = time.time() - hs if hs else None
            alive = age is not None and age < STALE_S
            if alive and not connected:
                log(f"connected ✔  try: ping {cfg['device']['tunnel_ip']}   (Ctrl+C to disconnect)")
            connected = alive
            if not hs and time.time() - started > 30:
                log("no handshake after 30 s: both sides may be behind symmetric NAT or UDP is blocked")
                started = time.time()
            # Stale session (device rebooted, we slept or changed networks, we were blocked): knock again.
            if not alive and time.time() - last_knock > 60:
                last_knock = time.time()
                try:
                    log(f"re-knocked, device at {tunnel.reknock(args)}")
                except SystemExit:
                    log("device did not answer the re-knock (blocked or offline); retrying in 60 s")
                except Exception as e:  # no network yet, DNS down, …: the next attempt may work
                    log(f"re-knock failed ({explain(e)}); retrying in 60 s")
    finally:
        wg_down(args.iface)


def cmd_resolve(args):
    cfg = load_cfg(Path(args.config))
    require_joined(cfg)
    ep, via, lan = knock(cfg, args)
    dev = cfg["device"]
    allowed = ", ".join(allowed_ips(cfg, lan))
    direct = lan or via in proto.DIRECT_VIA
    if lan:
        log("this config only works on the device's own network; for use elsewhere, run this again with --away")
    head = ("# Works only on the device's own network. For use elsewhere, run `p2ptun.py resolve --away`.\n" if lan else
            "# The device is directly reachable: this config keeps working until its public address changes.\n"
            if direct else
            f"# Hole punching: import into WireGuard within ~30 s; ListenPort MUST stay {args.port}.\n")
    listen = "" if direct else f"ListenPort = {args.port}\n"
    conf = f"""{head}[Interface]
PrivateKey = {cfg['private_key']}
Address = {cfg['address']}
{listen}
[Peer]
PublicKey = {dev['wg_pub']}
Endpoint = {ep}
AllowedIPs = {allowed}
PersistentKeepalive = 25
"""
    if args.out:
        # Contains the private key: write a fresh 0600 file and rename it over the target, so an
        # existing file's permissions (or a symlink at the path) are never reused.
        out = Path(args.out)
        tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(conf)
        os.replace(tmp, out)
        log(f"wrote {args.out}: import it into the WireGuard app")
    else:
        print("\n" + conf)


def cmd_pair(args):
    path = Path(args.config)
    cfg = json.loads(path.read_text()) if path.exists() else {}
    invite = proto.parse_invite(args.invite)
    if "private_key" not in cfg:
        cfg["private_key"] = proto.b64(proto.wg_genkey())
        save_cfg(path, cfg)
        log(f"new key written to {path} (mode 600)")
    priv = proto.unb64(cfg["private_key"], 32)
    log(f"pairing with device {invite['cfg']['device']['wg_pub'][:12]}… as '{invite['name']}'")
    try:
        reply = asyncio.run(pair_with(invite, priv))
    except RuntimeError as e:
        die(str(e))
    cfg.update({"name": reply.get("name", invite["name"]), "address": reply["address"],
                "device": invite["cfg"]["device"], "relays": invite["cfg"]["relays"]})
    save_cfg(path, cfg)
    log(f"paired ✔ as {cfg['name']} ({cfg['address']}); config saved to {path}")
    log("next: sudo python3 p2ptun.py up   (Linux)   or   python3 p2ptun.py resolve -o p2ptun.conf")


def cmd_show(args):
    cfg = load_cfg(Path(args.config))
    print(proto.b64(proto.wg_pubkey(proto.unb64(cfg["private_key"], 32))))


def explain(e: Exception) -> str:
    if isinstance(e, subprocess.CalledProcessError):
        return f"`{' '.join(e.cmd[:3])} …` failed: {(e.stderr or '').strip() or e.returncode}"
    return str(e) or type(e).__name__


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-c", "--config", default="p2ptun.json", help="client config file (default ./p2ptun.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("genkey", help="create a client key")
    g.add_argument("--force", action="store_true")
    j = sub.add_parser("join", help="store the device config shown by the web UI")
    j.add_argument("blob")
    for name, helptext in (("up", "connect (Linux, root)"), ("resolve", "print a wg-quick config (any OS)")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"local WireGuard UDP port (default {DEFAULT_PORT})")
        p.add_argument("--stun", nargs="+", default=DEFAULT_STUN, metavar="HOST:PORT")
        if name == "up":
            p.add_argument("--iface", default=DEFAULT_IFACE)
        else:
            p.add_argument("--away", action="store_true", help="use the device's public address even when on its network")
            p.add_argument("-o", "--out", help="write the config to this file (mode 600) instead of printing it")
    pr = sub.add_parser("pair", help="pair using an invite link/QR from the device web UI")
    pr.add_argument("invite", help="the invite link (https://…#p2ptun=…) or its p2ptun= value")
    sub.add_parser("pubkey", help="print this client's public key")
    args = ap.parse_args()
    try:
        {"genkey": cmd_genkey, "join": cmd_join, "up": cmd_up, "resolve": cmd_resolve, "pubkey": cmd_show,
         "pair": cmd_pair}[args.cmd](args)
    except (ValueError, KeyError, RuntimeError, OSError, subprocess.CalledProcessError) as e:
        die(explain(e))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
