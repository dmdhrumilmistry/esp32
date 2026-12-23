"""End to end: boots the real firmware in QEMU and attacks it.

A raw link into the emulated network injects attack frames, a local HTTPS server receives the push
notifications, and the official MCP client reads the results. QEMU has no Wi-Fi radio, so deauth and
access point detection are covered only by test_core.py.

Build first:
    python3 tests/test_emulator.py cert
    idf.py -B build-emulator -D SDKCONFIG=build-emulator/sdkconfig \\
        -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.emulator" build
Needs a recent Python, `pip install -r tests/requirements.txt` and qemu-system-xtensa
(idf_tools.py install qemu-xtensa).
"""
import asyncio
import http.client
import http.server
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build-emulator"
CERT, KEY = ROOT / "tests/emulator_ca.pem", ROOT / "tests/emulator_ca.key"
QEMU = shutil.which("qemu-system-xtensa")
PASSWORD = "correct horse battery"
ROUTER_MAC, INTRUDER, FAKE = bytes.fromhex("52550a000202"), bytes.fromhex("001122334455"), bytes.fromhex("00deadbeef01")


def make_cert():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=10.0.2.2",
                    "-addext", "subjectAltName=IP:10.0.2.2", "-keyout", str(KEY), "-out", str(CERT)], check=True,
                   capture_output=True)


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ip(s):
    return bytes(map(int, s.split(".")))


def arp(mac, addr):
    f = b"\xff" * 6 + mac + b"\x08\x06\x00\x01\x08\x00\x06\x04\x00\x02" + mac + ip(addr) + b"\0" * 6 + ip(addr)
    return f.ljust(60, b"\0")


def syn(mac, src, dst, dport, dst_mac):
    def csum(b):
        b += b"\0" * (len(b) % 2)
        s = sum(int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b), 2))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s & 0xFFFF).to_bytes(2, "big")
    t = (40000).to_bytes(2, "big") + dport.to_bytes(2, "big") + b"\0\0\0\1" + b"\0" * 4 + b"\x50\x02\x10\x00"
    t += csum(ip(src) + ip(dst) + b"\x00\x06\x00\x14" + t + b"\0" * 4) + b"\0\0"
    h = b"\x45\0\0\x28\0\1\0\0\x40\x06"
    h += csum(h + b"\0\0" + ip(src) + ip(dst)) + ip(src) + ip(dst)
    return (dst_mac + mac + b"\x08\x00" + h + t).ljust(60, b"\0")


class Push(http.server.BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        Push.got.append((self.path, self.headers.get("Title"), body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


@unittest.skipUnless(QEMU and (BUILD / "sentinel.bin").exists() and CERT.exists(), "emulator build or QEMU missing")
class TestEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        flash, cls.serial = Path(cls.tmp.name) / "flash.bin", Path(cls.tmp.name) / "serial.log"
        subprocess.run([sys.executable, "-m", "esptool", "--chip", "esp32", "merge_bin", "--fill-flash-size", "4MB",
                        "-o", str(flash), "@flash_args"], cwd=BUILD, check=True, capture_output=True)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Push)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.addClassCleanup(srv.server_close)
        cls.addClassCleanup(srv.shutdown)
        cls.push_url = f"https://10.0.2.2:{srv.server_port}/my-topic"
        cls.web, cls.telnet = free_port(), free_port()
        tx, rx = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_DGRAM)
        cls.wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.addClassCleanup(cls.wire.close)
        cls.wire.bind(("127.0.0.1", tx))
        cls.wire.connect(("127.0.0.1", rx))
        cls.command = (
            [QEMU, "-machine", "esp32", "-display", "none", "-monitor", "none", "-serial", f"file:{cls.serial}",
             "-drive", f"file={flash},if=mtd,format=raw",
             "-global", "driver=timer.esp32.timg,property=wdt_disable,value=true",
             "-netdev", f"user,id=u,hostfwd=tcp:127.0.0.1:{cls.web}-:80,hostfwd=tcp:127.0.0.1:{cls.telnet}-:23",
             "-netdev", f"socket,id=s,udp=127.0.0.1:{tx},localaddr=127.0.0.1:{rx}",
             "-netdev", "hubport,id=h1,hubid=0,netdev=u", "-netdev", "hubport,id=h2,hubid=0,netdev=s",
             "-net", "nic,model=open_eth"])
        cls.qemu, cls.past_logs, cls.cookie = None, "", None
        cls.addClassCleanup(cls.power_off)
        cls.power_on()

    @classmethod
    def power_on(cls):
        cls.qemu = subprocess.Popen(cls.command)

    @classmethod
    def power_off(cls):
        cls.qemu.kill()
        cls.qemu.wait()
        cls.past_logs += cls.serial.read_text(errors="replace")
        cls.serial.write_text("")

    def restarted(self):
        """Waits for the firmware to restart itself, then power-cycles the board (flash is kept).

        QEMU leaves the ESP32's timer interrupt pending across a software restart, which crashes
        ESP-IDF's own start-up code before the application runs. Real hardware resets the timer.
        """
        boots = self.log().count("cpu_start: Multicore app")
        self.until("the restart", lambda: self.log().count("cpu_start: Multicore app") > boots)
        self.assertNotIn("Guru Meditation", self.log().split("cpu_start: Multicore app")[boots])
        self.power_off()
        self.power_on()
        self.online()
        self.until("login page", lambda: self.http("GET", "/api/state")[1] == {"mode": "login"})

    def online(self):
        """Waits for the network. The emulated Ethernet driver crashes if a packet arrives before ESP-IDF has
        started the interface; Wi-Fi delivers none that early."""
        self.until("the network", lambda: "eth ip: " in self.log())

    # --- helpers ---
    def log(self):
        return self.serial.read_text(errors="replace")

    def http(self, method, path, body=None, headers=None, raw=None):
        c = http.client.HTTPConnection("127.0.0.1", self.web, timeout=20)
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        data = raw
        if body is not None:
            data, h["Content-Type"] = json.dumps(body), "application/json"
        try:
            c.request(method, path, data, h)
            r = c.getresponse()
            text = r.read().decode()
            if r.getheader("Set-Cookie"):
                type(self).cookie = r.getheader("Set-Cookie").split(";")[0]
            return r.status, json.loads(text) if text.startswith("{") else text
        finally:
            c.close()

    def until(self, what, fn, timeout=60):
        end, last = time.time() + timeout, None
        while time.time() < end:
            try:
                last = fn()
                if last:
                    return last
            except (OSError, http.client.HTTPException) as e:
                last = e
            time.sleep(0.3)
        self.fail(f"timed out waiting for {what} (last: {last!r})\n--- serial ---\n{self.log()[-3000:]}")

    def state(self):
        st, s = self.http("GET", "/api/state")
        self.assertEqual(st, 200)
        return s

    def event(self, kind, text=""):
        return self.until(f"event {kind} {text}", lambda: next(
            (e for e in self.state()["log"]["events"] if e["kind"] == kind and text in e["message"]), None))

    def pushed(self, text):
        return self.until(f"push {text!r}", lambda: next((p for p in Push.got if text in p[2]), None))

    # --- the story, in order ---
    def test_1_setup_and_login(self):
        self.online()
        self.until("setup mode", lambda: self.http("GET", "/api/state") == (200, {"mode": "setup"}))
        self.assertEqual(self.http("POST", "/api/login", {"password": PASSWORD})[0], 403)
        self.assertEqual(self.http("POST", "/mcp", {})[0], 401)
        self.assertEqual(self.http("POST", "/api/setup", {"ssid": "x", "wifi_pass": "short", "admin_pass": PASSWORD})[0], 400)
        self.assertEqual(self.http("POST", "/api/setup", {"ssid": 'Home "5"', "wifi_pass": "12345678", "admin_pass": PASSWORD})[0], 200)
        self.restarted()
        self.assertEqual(self.http("POST", "/api/setup", {"ssid": "x", "wifi_pass": "", "admin_pass": PASSWORD})[0], 403)
        self.assertEqual(self.http("POST", "/api/honeypot", {"ports": ""})[0], 401)
        self.assertEqual(self.http("POST", "/api/login", {"password": "wrong password"})[0], 401)
        self.assertEqual(self.http("POST", "/api/login", {"password": PASSWORD})[0], 200)
        self.assertEqual(self.state()["status"]["network"]["ssid"], 'Home "5"')

    def test_2_deeply_nested_json_does_not_crash_it(self):
        st, _ = self.http("POST", "/api/login", raw="[" * 2000, headers={"Content-Type": "application/json"})
        self.assertEqual(st, 400)
        self.assertEqual(self.http("POST", "/api/login", raw="a=1", headers={"Content-Type": "text/plain"})[0], 400)
        self.assertEqual(self.http("POST", "/api/login", {"password": "x" * 3000})[0], 413)
        self.state()
        # A client that never finishes its request must not block the others for long.
        with socket.create_connection(("127.0.0.1", self.web)) as slow:
            slow.sendall(b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n{")
            time.sleep(0.5)
            start = time.time()
            self.state()
            self.assertLess(time.time() - start, 19)

    def test_3_push_notifications(self):
        self.assertEqual(self.http("POST", "/api/alerts", {"url": "http://10.0.2.2/x"})[0], 400)
        self.assertEqual(self.http("POST", "/api/alerts", {"url": self.push_url})[0], 200)
        self.assertEqual(self.http("POST", "/api/alerts", {"test": True})[0], 200)
        self.assertEqual(self.pushed("Test:")[:2], ("/my-topic", "Sentinel"))
        push = self.until("delivery status", lambda: (p := self.state()["status"]["push_notifications"])["last_result"] and p)
        self.assertEqual(push, {"service": "10.0.2.2", "last_result": "ok"})  # never the secret path

    def test_4_learning_then_new_device(self):
        self.until("scan finds the router", lambda: any(d["ip"] == "10.0.2.2" for d in self.state()["lan"]["devices"]))
        self.event("learning", "are now trusted")
        self.assertTrue(all(d["reviewed"] for d in self.state()["lan"]["devices"]))
        self.wire.send(arp(INTRUDER, "10.0.2.77"))
        self.event("new_device", "00:11:22:33:44:55 at 10.0.2.77")
        self.pushed("00:11:22:33:44:55 at 10.0.2.77")
        self.assertEqual(self.http("POST", "/api/device", {"action": "review", "mac": "00:11:22:33:44:55", "name": "<b>x"})[0], 400)
        self.assertEqual(self.http("POST", "/api/device", {"action": "review", "mac": "00:11:22:33:44:55", "name": "Dana's TV"})[0], 200)
        dev = next(d for d in self.state()["lan"]["devices"] if d["mac"] == "00:11:22:33:44:55")
        self.assertEqual((dev["name"], dev["reviewed"], dev["online"]), ("Dana's TV", True, True))

    def test_5_router_impersonation(self):
        self.wire.send(arp(FAKE, "10.0.2.2"))
        e = self.event("gateway_spoofing")
        self.assertEqual(e["severity"], "alert")
        self.assertIn("00:de:ad:be:ef:01 claims to be your router (10.0.2.2, normally 52:55:0a:00:02:02)", e["message"])
        self.pushed("claims to be your router")
        # An attacker who changes address all the time gets a few reports, then one summary.
        for i in range(60):
            self.wire.send(arp(bytes([0, 0xDE, 0xAD, 0, 1, i]), "10.0.2.2"))
            time.sleep(0.02)
        self.event("gateway_spoofing", "Even more addresses")
        self.assertLessEqual(sum(e["kind"] == "gateway_spoofing" for e in self.state()["log"]["events"]), 4)

    def test_6_honeypot(self):
        with socket.create_connection(("127.0.0.1", self.telnet), timeout=20) as s:
            s.settimeout(20)
            self.assertIn(b"login:", s.recv(64))
            s.sendall(b"root\r\n" * 50)
            self.assertEqual(s.recv(64), b"")  # hangs up by itself
        self.event("honeypot", "10.0.2.2 (52:55:0a:00:02:02) touched honeypot port 23 (Telnet)")
        # A half-open scan never completes a connection and must still be noticed.
        me = self.state()["status"]["network"]["ip"]
        for _ in range(5):
            self.wire.send(syn(INTRUDER, "10.0.2.77", me, 22, b"\xff" * 6))
        self.event("honeypot", "10.0.2.77 (Dana's TV, 00:11:22:33:44:55) touched honeypot port 22 (SSH)")
        time.sleep(1)
        hits = [e for e in self.state()["log"]["events"] if e["kind"] == "honeypot"]
        self.assertEqual(len(hits), 2, "repeats must be muted")
        # More visitors than it serves at once: it must recover.
        socks = [socket.create_connection(("127.0.0.1", self.telnet), timeout=20) for _ in range(8)]
        for s in socks:
            s.close()

        def answers():
            with socket.create_connection(("127.0.0.1", self.telnet), timeout=5) as s:
                s.settimeout(5)
                return b"login:" in s.recv(64)
        self.until("honeypot recovers", answers)

    def test_7_mcp(self):
        self.assertEqual(self.http("POST", "/mcp", {})[0], 401)
        st, r = self.http("POST", "/api/mcp-token", {"enabled": True})
        auth = {"Authorization": "Bearer " + r["token"]}
        self.assertEqual(self.http("POST", "/mcp", {}, {"Authorization": "Bearer " + "0" * 64})[0], 401)
        self.event("login", "wrong token")
        # New bait ports open at once, even though visitors have just used the old ones.
        for ports in ("", "22, 23"):
            self.assertEqual(self.http("POST", "/api/honeypot", {"ports": ports})[0], 200)
        self.assertNotIn("could not be opened", self.log())
        self.assertEqual(self.http("POST", "/mcp", {}, {**auth, "Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.http("GET", "/mcp", headers=auth)[0], 405)
        # The AI token must not work as an admin session.
        cookie, type(self).cookie = self.cookie, "sid=" + r["token"]
        self.assertEqual(self.http("GET", "/api/state"), (200, {"mode": "login"}))
        type(self).cookie = cookie

        import httpx2
        from mcp.client import Client
        from mcp.client.streamable_http import streamable_http_client

        async def ask(mode):
            async with httpx2.AsyncClient(headers=auth, timeout=30) as hc:
                async with Client(streamable_http_client(f"http://127.0.0.1:{self.web}/mcp", http_client=hc), mode=mode) as c:
                    names = {t.name for t in (await c.list_tools()).tools}
                    out = {}
                    for n in sorted(names):
                        res = await c.call_tool(n, {})
                        self.assertFalse(res.is_error)
                        out[n] = json.loads(res.content[0].text)
                    bad = await c.call_tool("list_events", {"limit": 1000})
                    self.assertTrue(bad.is_error)
                    return out

        for mode in ("legacy", "auto", "2026-07-28"):
            with self.subTest(mode=mode):
                out = asyncio.run(ask(mode))
                self.assertGreaterEqual(out["get_security_status"]["events_since_boot"]["alert"], 3)
                self.assertTrue(any(e["kind"] == "honeypot" for e in out["list_events"]["events"]))
                self.assertTrue(any(d["name"] == "Dana's TV" for d in out["list_devices"]["devices"]))
        self.assertEqual(self.http("POST", "/api/mcp-token", {"enabled": False})[0], 200)
        self.assertEqual(self.http("POST", "/mcp", {}, auth)[0], 401)

    def test_8_floods(self):
        for i in range(3000):
            self.wire.send(arp(bytes([0, 0x99, 0, 0, i >> 8, i & 255]), f"10.0.2.{100 + i % 100}"))
            if i % 50 == 0:
                time.sleep(0.02)
        self.event("new_device", "More than 10 new devices")
        s = self.state()
        self.assertLessEqual(sum(e["kind"] == "new_device" for e in s["log"]["events"]), 13)
        self.assertTrue(any(d["name"] == "Dana's TV" for d in s["lan"]["devices"]), "known devices must survive")
        self.assertTrue(any(e["kind"] == "honeypot" for e in s["log"]["events"]))

    def test_9_restart_lockout_and_alerts_off(self):
        self.assertEqual(self.http("POST", "/api/reboot", {})[0], 200)
        self.restarted()
        for _ in range(5):
            st, _ = self.http("POST", "/api/login", {"password": "guess guess"})
        self.assertEqual(st, 429)
        self.assertEqual(self.http("POST", "/api/login", {"password": PASSWORD})[0], 429)
        self.pushed("Repeated wrong admin passwords")
        self.until("lockout ends", lambda: self.http("POST", "/api/login", {"password": PASSWORD})[0] == 200, 80)
        dev = next(d for d in self.state()["lan"]["devices"] if d["mac"] == "00:11:22:33:44:55")
        self.assertEqual((dev["name"], dev["reviewed"]), ("Dana's TV", True))
        self.assertEqual(self.state()["status"]["sensors"]["learning_left_s"], 0)
        # The router is remembered across the restart: an attack that is already going on isn't trusted.
        Push.got.clear()
        self.wire.send(arp(FAKE, "10.0.2.2"))
        self.event("gateway_spoofing", "normally 52:55:0a:00:02:02")
        # Whoever takes over Sentinel and changes the address twice can't hide it from the first one.
        self.assertEqual(self.http("POST", "/api/alerts", {"url": self.push_url.replace("my-topic", "theirs")})[0], 200)
        self.assertEqual(self.http("POST", "/api/alerts", {"url": ""})[0], 200)
        self.assertEqual(self.pushed("turned off or moved")[0], "/my-topic")
        self.assertNotIn("Guru Meditation", self.log())
        self.assertNotIn("abort()", self.log())


if __name__ == "__main__":
    if sys.argv[1:] == ["cert"]:
        make_cert()
    else:
        unittest.main(failfast=True)
