#!/usr/bin/env python3
"""Shows the Wi-Fi networks, Wi-Fi devices and Bluetooth LE devices an ESP32 running this firmware can hear.

  python3 sniff.py                          live list of everything
  python3 sniff.py --wireshark              look at the packets in Wireshark while they arrive
  python3 sniff.py -w capture.pcapng        save them for later
  python3 sniff.py --wifi --channels 6      stay on one channel and miss less

It only listens. Use it on your own networks and devices, or where you have permission.
"""
import argparse
import binascii
import os
import shutil
import signal
import struct
import subprocess
import sys
import time

VERSION = 1
BROADCAST = b"\xff" * 6
COMPANIES = {0x0006: "Microsoft", 0x004C: "Apple", 0x0059: "Nordic", 0x0075: "Samsung", 0x00E0: "Google", 0x0157: "Huami",
             0x038F: "Xiaomi", 0x02E5: "Espressif"}


# --- serial protocol (see main/link.h) ---
def uncobs(b):
    out, i = bytearray(), 0
    while i < len(b):
        n = b[i]
        if n == 0 or i + n > len(b):
            raise ValueError("damaged")
        out += b[i + 1:i + n]
        i += n
        if n < 255 and i < len(b):
            out.append(0)
    return bytes(out)


class Decoder:
    """Turns serial bytes into records. Damaged ones and boot messages are skipped; `damaged` counts records lost."""

    def __init__(self):
        self.buf, self.damaged = bytearray(), 0

    def feed(self, data):
        self.buf += data
        *parts, rest = self.buf.split(b"\0")
        self.buf = rest[-4096:]
        for p in parts:
            try:
                r = uncobs(p)
                if len(r) >= 3 and binascii.crc_hqx(r[:-2], 0xFFFF) == int.from_bytes(r[-2:], "little"):
                    yield chr(r[0]), r[1:-2]
                    continue
            except ValueError:
                pass
            if p:
                self.damaged += 1


# --- capture files ---
class Pcapng:
    """One file with two sources: Wi-Fi frames with a radiotap header, and Bluetooth HCI packets."""

    def __init__(self, f):
        self.f = f
        self.block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        for linktype, name in ((127, b"Wi-Fi"), (201, b"Bluetooth LE")):
            name += b"\0" * (-len(name) % 4)
            self.block(1, struct.pack("<HHI", linktype, 0, 0) + struct.pack("<HH", 2, len(name.rstrip(b"\0"))) + name + b"\0" * 4)

    def block(self, kind, body):
        n = len(body) + 12
        self.f.write(struct.pack("<II", kind, n) + body + struct.pack("<I", n))

    def packet(self, source, when, data, on_air):
        t = int(when * 1e6)
        self.block(6, struct.pack("<IIIII", source, t >> 32, t & 0xFFFFFFFF, len(data), on_air) + data + b"\0" * (-len(data) % 4))

    def wifi(self, when, t, channel, rssi, on_air, frame):
        mhz = 2484 if channel == 14 else 2407 + 5 * channel
        head = struct.pack("<BBHIQHHb", 0, 0, 21, 1 << 0 | 1 << 3 | 1 << 5, t, mhz, 0x0080, rssi)
        self.packet(0, when, head + frame, len(head) + on_air)

    def ble(self, when, packet):
        self.packet(1, when, b"\0\0\0\1" + packet, 4 + len(packet))  # 1: from the controller


# --- what the packets say ---
def mac(b):
    return b.hex(":")


def clean(b):
    """Names come from strangers: no control characters may reach the terminal."""
    return "".join(c if c.isprintable() else "·" for c in b.decode("utf-8", "replace"))


def tags(b):
    """(type, value) of each element in a Wi-Fi management frame. Stops at the first damaged one."""
    i = 0
    while i + 2 <= len(b) and i + 2 + b[i + 1] <= len(b):
        yield b[i], b[i + 2:i + 2 + b[i + 1]]
        i += 2 + b[i + 1]


def rsn_security(v):
    try:
        i = 6
        i += 2 + 4 * struct.unpack_from("<H", v, i)[0]
        n = struct.unpack_from("<H", v, i)[0]
        suites = {v[j + 3] for j in range(i + 2, i + 2 + 4 * n, 4) if v[j:j + 3] == b"\x00\x0f\xac"}
    except (struct.error, IndexError):
        return "WPA2"
    names = [name for name, s in (("WPA2", {2, 6}), ("WPA3", {8, 9, 24, 25}), ("Enterprise", {1, 3, 5, 11, 12, 13}), ("Enhanced Open", {18}))
             if suites & s]
    return "/".join(names) or "WPA2"


class World:
    def __init__(self):
        self.networks, self.stations, self.ble = {}, {}, {}

    def wifi(self, when, channel, rssi, f):
        if len(f) < 24:
            return
        kind, a1, a2, a3 = f[0] & 0xFC, f[4:10], f[10:16], f[16:22]
        if kind in (0x80, 0x50) and len(f) >= 36:  # beacon, probe response
            n = self.networks.setdefault(a3, {"ssid": "", "security": "?", "channel": channel})
            private, security = f[34] & 0x10, None
            for t, v in tags(f[36:]):
                if t == 0 and v.strip(b"\0"):
                    n["ssid"] = clean(v)
                elif t == 3 and len(v) == 1:
                    n["channel"] = v[0]
                elif t == 48:
                    security = rsn_security(v)
                elif t == 221 and v.startswith(b"\x00\x50\xf2\x01"):
                    security = security or "WPA"
            n.update(security=security or ("WEP" if private else "open"), rssi=rssi, seen=when)
        elif kind == 0x40:  # probe request
            s = self.station(when, a2, rssi)
            for t, v in tags(f[24:]):
                if t == 0 and v and len(s["asks"]) < 10:
                    s["asks"].add(clean(v))
        elif f[0] & 0x0C == 0x08:
            way = f[1] & 3
            if way == 1:  # to the access point
                self.station(when, a2, rssi)["ap"] = a1
            elif way == 2 and not a1[0] & 1 and a1 in self.stations:  # from it; the signal is the access point's
                self.stations[a1].update(ap=a2, seen=when)

    def station(self, when, addr, rssi):
        s = self.stations.setdefault(addr, {"ap": None, "asks": set()})
        s.update(rssi=rssi, seen=when)
        return s

    def hci(self, when, p):
        """LE advertising reports."""
        if len(p) < 5 or p[0] != 4 or p[1] != 0x3E or p[3] != 2:
            return
        i = 5
        for _ in range(p[4]):
            if i + 9 > len(p) or i + 10 + p[i + 8] > len(p):
                return
            kind, addr, n = p[i + 1], p[i + 2:i + 8][::-1], p[i + 8]
            data, rssi = p[i + 9:i + 9 + n], struct.unpack_from("b", p, i + 9 + n)[0]
            i += 10 + n
            d = self.ble.setdefault((kind, addr), {"name": "", "info": "", "count": 0})
            d.update(rssi=rssi, seen=when, count=d["count"] + 1)
            self.advert(d, data)

    @staticmethod
    def advert(d, data):
        i = 0
        while i + 1 < len(data) and data[i] and i + 1 + data[i] <= len(data):
            t, v = data[i + 1], data[i + 2:i + 1 + data[i]]
            i += 1 + data[i]
            if t in (8, 9) and v:
                d["name"] = clean(v)
            elif t == 0xFF and len(v) >= 2:
                company = int.from_bytes(v[:2], "little")
                d["info"] = COMPANIES.get(company, f"company 0x{company:04x}")
                if company == 0x4C and v[2:3] == b"\x12":
                    d["info"] = "Apple Find My (AirTag or similar)"

    def lines(self, now):
        def ago(x):
            s = int(now - x["seen"])
            return "now" if s < 5 else f"{s} s" if s < 120 else f"{s // 60} min"

        def strongest(d):
            return sorted(d.items(), key=lambda kv: -kv[1]["rssi"])
        out = [f"WI-FI NETWORKS ({len(self.networks)})", f"  {'name':32} {'address':17} {'ch':>2} {'dBm':>4}  {'security':14} seen"]
        out += [f"  {n['ssid'] or '(hidden)':32} {mac(b):17} {n['channel']:2} {n['rssi']:4}  {n['security']:14} {ago(n)}"
                for b, n in strongest(self.networks)]
        out += ["", f"WI-FI DEVICES ({len(self.stations)})", f"  {'address':17} {'dBm':>4}  {'connected to / looking for':44} seen"]
        for b, s in strongest(self.stations):
            ap = self.networks.get(s["ap"], {}).get("ssid") or (mac(s["ap"]) if s["ap"] else "")
            text = ap + ("  looks for " + ", ".join(sorted(s["asks"])) if s["asks"] else "")
            out.append(f"  {mac(b):17} {s['rssi']:4}  {text.strip():44} {ago(s)}")
        out += ["", f"BLUETOOTH LE ({len(self.ble)})", f"  {'address':17} {'dBm':>4}  {'address type':12} {'name':24} {'maker':34} seen"]
        for (kind, b), d in strongest(self.ble):
            at = "public" if not kind & 1 else {3: "static", 1: "changing", 0: "changing"}.get(b[0] >> 6, "random")
            out.append(f"  {mac(b):17} {d['rssi']:4}  {at:12} {d['name']:24} {d['info']:34} {ago(d)}")
        return out


# --- the board ---
class Board:
    def __init__(self, port, baud):
        import serial
        self.lost_error, self.write_timeout = serial.SerialException, serial.SerialTimeoutException
        self.s = serial.serial_for_url(port, baudrate=baud, timeout=0.2, write_timeout=1, do_not_open=True)
        try:  # many boards restart when these lines change
            self.s.dtr = self.s.rts = False
        except (ValueError, OSError):
            pass
        self.s.open()
        self.decoder = Decoder()

    def send(self, line):
        try:
            self.s.write(line.encode() + b"\n")
        except self.write_timeout:
            pass  # a built-in USB port that the firmware doesn't read. The missing answer gets reported

    def records(self):
        return list(self.decoder.feed(self.s.read(max(1, min(self.s.in_waiting, 65536)))))

    def connect(self, timeout=10):
        """Waits for the board; returns its clock's offset to ours."""
        end = time.time() + timeout
        self.send("")  # ends a half-sent command
        self.send("stop")
        while time.time() < end:
            self.send("hi")
            until = time.time() + 0.5
            while time.time() < until:
                for kind, r in self.records():
                    if kind == "H":
                        return self.hello(r)
        raise RuntimeError("the board doesn't answer. Is the sniffer firmware on it, is this the right port, and is no "
                           "other program (such as idf.py monitor) using it?")

    def hello(self, r):
        if len(r) != 9 or r[0] != VERSION:
            raise RuntimeError("the firmware and sniff.py are from different versions: flash the board again")
        self.decoder.damaged = 0
        return time.time() - int.from_bytes(r[1:], "little") / 1e6


def parse_channels(text):
    mask = 0
    for part in text.split(","):
        a, _, b = part.partition("-")
        a, b = int(a), int(b or a)
        if not 1 <= a <= b <= 13:
            raise argparse.ArgumentTypeError("channels are 1 to 13, like 1,6,11 or 1-13")
        mask |= sum(1 << (c - 1) for c in range(a, b + 1))
    return mask


def find_port():
    from serial.tools import list_ports
    ports = [p.device for p in list_ports.comports() if p.vid is not None]
    if len(ports) != 1:
        raise RuntimeError("no board found: connect it by USB, or name its port with --port" if not ports else
                           "several serial devices found, choose one with --port: " + ", ".join(ports))
    return ports[0]


def run(args):
    world, outs, closers = World(), [], []
    board = Board(args.port or find_port(), args.baud)
    offset = board.connect()
    both = args.wifi == args.ble
    go = f"go {int(both or args.wifi)} {int(both or args.ble)} {args.channels} {args.dwell} {int(args.full)}"
    if args.write:
        # Other people's devices are in there: readable for you only.
        f = os.fdopen(os.open(args.write, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600), "wb")
        outs.append(Pcapng(f))
        closers.append(f.close)
    if args.wireshark:
        exe = shutil.which("wireshark") or next((p for p in (
            "/Applications/Wireshark.app/Contents/MacOS/Wireshark", r"C:\Program Files\Wireshark\Wireshark.exe") if os.path.exists(p)), None)
        if not exe:
            raise RuntimeError("Wireshark is not installed. Use -w FILE to save the packets instead")
        ws = subprocess.Popen([exe, "-k", "-i", "-"], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
        outs.append(Pcapng(ws.stdin))
        ws.stdin.flush()
    board.send(go)
    live = sys.stdout.isatty()
    status, started, drawn, silent, errors = None, time.time(), 0.0, time.time(), []
    try:
        while not args.seconds or time.time() - started < args.seconds:
            for kind, r in board.records():
                silent = time.time()
                if kind == "W" and len(r) >= 12:
                    t, channel, rssi, on_air = struct.unpack_from("<QBbH", r)
                    world.wifi(offset + t / 1e6, channel, rssi, r[12:])
                    for o in outs:
                        o.wifi(offset + t / 1e6, t, channel, rssi, on_air, r[12:])
                elif kind == "B" and len(r) > 8:
                    when = offset + int.from_bytes(r[:8], "little") / 1e6
                    world.hci(when, r[8:])
                    for o in outs:
                        o.ble(when, r[8:])
                elif kind == "S" and len(r) == 21:
                    status = struct.unpack("<BIII", r[8:])
                elif kind == "E":
                    text = clean(r)
                    if text not in errors:
                        errors.append(text)
                        print("board: " + text, file=sys.stderr)
                elif kind == "H":  # it restarted
                    offset = board.hello(r)
                    board.send(go)
            if time.time() - silent > 10:
                raise RuntimeError("the board stopped sending")
            for o in outs:
                o.f.flush()
            if live and time.time() - drawn > 1:
                drawn = time.time()
                show(world, status, board, errors)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:
        print("Wireshark was closed")
    except board.lost_error as e:
        raise RuntimeError(f"lost the connection to the board ({e})") from None
    finally:
        try:
            board.send("stop")
        except Exception:
            pass
        for c in closers:
            c()
    if live:
        print("\x1b[2J\x1b[H", end="")
    print("\n".join(world.lines(time.time())))
    print("\n" + footer(status, board))
    if args.write:
        print("saved to " + args.write)


def footer(status, board):
    if not status:
        return "no status from the board yet"
    channel, wifi, ble, lost = status
    where = {0: "Bluetooth", 255: "nothing"}.get(channel, f"Wi-Fi channel {channel}")
    text = f"{wifi} Wi-Fi and {ble} Bluetooth packets heard, listening to {where}"
    if lost or board.decoder.damaged:
        text += f", {lost + board.decoder.damaged} lost because the serial port is too slow"
    return text


def show(world, status, board, errors):
    size = shutil.get_terminal_size()
    lines = world.lines(time.time())
    room = max(size.lines - 4, 5)
    if len(lines) > room:
        lines = lines[:room - 1] + [f"  … {len(lines) - room + 1} more lines, all shown when you stop"]
    lines += ["", footer(status, board) + ". Ctrl+C stops."] + ["board: " + e for e in errors[-1:]]
    print("\x1b[2J\x1b[H" + "\n".join(x[:size.columns - 1] for x in lines), end="", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help="serial port, like /dev/ttyUSB0 or COM3 (found by itself if there is only one)")
    ap.add_argument("--baud", type=int, default=921600, help="must match the firmware (default 921600)")
    ap.add_argument("--wifi", action="store_true", help="only Wi-Fi")
    ap.add_argument("--ble", action="store_true", help="only Bluetooth LE")
    ap.add_argument("--channels", type=parse_channels, default="1-13", help="Wi-Fi channels, like 6 or 1,6,11 (default 1-13)")
    ap.add_argument("--dwell", type=int, default=250, help="milliseconds per Wi-Fi channel (default 250)")
    ap.add_argument("--full", action="store_true", help="also keep the contents of data packets, not just who sends to whom")
    ap.add_argument("-w", "--write", metavar="FILE", help="save the packets (pcapng, for Wireshark)")
    ap.add_argument("--wireshark", action="store_true", help="open Wireshark and show the packets there as they arrive")
    ap.add_argument("--seconds", type=float, help="stop after this long (default: at Ctrl+C)")
    args = ap.parse_args()
    if not 50 <= args.dwell <= 60000:
        ap.error("--dwell must be 50 to 60000")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        run(args)
    except ModuleNotFoundError as e:
        sys.exit(f"error: {e}. Run: pip install -r requirements.txt")
    except (RuntimeError, OSError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
