"""End to end: boots the real p2ptun firmware in QEMU, connects to it with WireGuard and attacks it.

Build first:
    cd firmware && idf.py -B build-emulator -D SDKCONFIG=build-emulator/sdkconfig \\
        -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.emulator" build
Needs `pip install -r client/requirements.txt "esptool<5"` and qemu-system-xtensa (idf_tools.py install
qemu-xtensa). QEMU has no Wi-Fi radio and no internet, so Wi-Fi, relays, STUN and port mapping aren't covered.
A local server stands in for the DNS service.
"""
import base64
import http.client
import http.server
import ipaddress
import json
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / "client")]
import p2ptun_proto  # noqa: E402
from wg_client import WgClient, ping  # noqa: E402

BUILD = Path(__file__).resolve().parents[1] / "firmware/build-emulator"
QEMU = shutil.which("qemu-system-xtensa")
PASSWORD = "correct horse battery"
JSON = {"Content-Type": "application/json"}


class FakeDynDns(http.server.BaseHTTPRequestHandler):
    """A DynDNS2 service."""
    seen, status, reply = [], 200, "good"

    def do_GET(self):
        self.seen.append({"path": self.path, "auth": self.headers["Authorization"], "agent": self.headers["User-Agent"]})
        self.send_response(self.status)
        if self.status == 302:
            self.send_header("Location", "/elsewhere")
        self.end_headers()
        self.wfile.write(self.reply.encode())

    def log_message(self, *args):
        pass


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(QEMU and (BUILD / "p2ptun.bin").exists(), "emulator build or QEMU missing")
class TestEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        flash, cls.serial = Path(tmp.name) / "flash.bin", Path(tmp.name) / "serial.log"
        subprocess.run([sys.executable, "-m", "esptool", "--chip", "esp32", "merge_bin", "--fill-flash-size", "4MB",
                        "-o", str(flash), "@flash_args"], cwd=BUILD, check=True, capture_output=True)
        cls.web, cls.wg = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
        cls.lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # raw Ethernet frames to and from the board's network
        cls.lan.bind(("127.0.0.1", 0))
        cls.addClassCleanup(cls.lan.close)
        cls.lan_port = free_port(socket.SOCK_DGRAM)
        cls.command = [QEMU, "-machine", "esp32", "-display", "none", "-monitor", "none", "-serial", f"file:{cls.serial}",
                       "-drive", f"file={flash},if=mtd,format=raw",
                       "-global", "driver=timer.esp32.timg,property=wdt_disable,value=true",
                       "-netdev", f"user,id=net,ipv6-net=2001:db8:a::/64,hostfwd=tcp:127.0.0.1:{cls.web}-:80,hostfwd=udp:127.0.0.1:{cls.wg}-:51820",
                       "-netdev", f"socket,id=raw,udp=127.0.0.1:{cls.lan.getsockname()[1]},localaddr=127.0.0.1:{cls.lan_port}",
                       "-netdev", "hubport,id=h1,hubid=0,netdev=net", "-netdev", "hubport,id=h2,hubid=0,netdev=raw",
                       "-nic", "hubport,hubid=0,model=open_eth"]
        cls.cookie = cls.client = None
        cls.qemu = subprocess.Popen(cls.command)
        cls.addClassCleanup(cls.power_off)

    @classmethod
    def power_off(cls):
        cls.qemu.kill()
        cls.qemu.wait()
        cls.serial.write_text("")

    # --- helpers ---
    def log(self):
        return self.serial.read_text(errors="replace")

    def http(self, method, path, body=None, raw=None, timeout=20):
        c = http.client.HTTPConnection("127.0.0.1", self.web, timeout=timeout)
        try:
            c.request(method, path, json.dumps(body) if body is not None else raw,
                      {**JSON, **({"Cookie": self.cookie} if self.cookie else {})})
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

    def online(self):
        """Waits for the network. The emulated Ethernet driver crashes if a packet arrives before ESP-IDF has
        started the interface; Wi-Fi delivers none that early."""
        self.until("the network", lambda: "eth ip: " in self.log())

    def restarted(self, timeout=60):
        """QEMU leaves the ESP32's timer interrupt pending across a software restart, which crashes ESP-IDF's
        start-up code before the application runs. So wait for the restart, then switch it off and on."""
        self.until("the restart", lambda: self.log().count("rst:0x") > 1, timeout)
        self.power_off()
        type(self).qemu = subprocess.Popen(self.command)
        self.online()

    def state(self):
        st, s = self.http("GET", "/api/state")
        self.assertEqual((st, s["mode"]), (200, "admin"))
        return s

    def peer(self):
        return self.state()["peers"][0]

    # --- the story, in order ---
    def test_1_setup_and_first_start(self):
        self.online()
        self.until("setup mode", lambda: self.http("GET", "/api/state", timeout=5) == (200, {"mode": "setup"}))
        # Real networks may use all 32 characters.
        st, _ = self.http("POST", "/api/setup", {"ssid": "A" * 32, "wifi_pass": "12345678", "admin_pass": PASSWORD})
        self.assertEqual(st, 200)
        self.restarted()
        self.until("login page", lambda: self.http("GET", "/api/state", timeout=5) == (200, {"mode": "login"}), 90)
        self.assertNotIn("Guru Meditation", self.log())
        self.assertEqual(self.http("POST", "/api/peers/add", {})[0], 401)
        self.assertEqual(self.http("POST", "/api/login", {"password": PASSWORD})[0], 200)

    def test_2_tunnel(self):
        dev = self.state()["device"]
        c = type(self).client = WgClient(base64.b64decode(dev["wg_pub"]), ("127.0.0.1", self.wg))
        self.assertFalse(c.handshake(), "unknown keys must get no answer")
        st, r = self.http("POST", "/api/peers/add", {"name": "laptop", "pubkey": base64.b64encode(c.pub).decode()})
        self.assertEqual(st, 200, r)
        type(self).ip = self.peer()["ip"]
        self.until("handshake", c.handshake)
        self.assertTrue(c.ping(self.ip, dev["tunnel_ip"], 1), "the device must answer through the tunnel")
        self.assertTrue(c.ping(self.ip, "10.0.2.2", 2), "the LAN must be reachable through the tunnel")
        p = self.peer()
        self.assertTrue(p["up"])
        self.assertGreater(min(p["rx_bytes"], p["tx_bytes"]), 0)

    def test_3_replayed_packets_have_no_effect(self):
        c, dev = self.client, self.state()["device"]["tunnel_ip"]
        self.until("handshake", c.handshake)
        first, keepalive = c.data(ping(self.ip, dev, 10)), c.data()
        attacker = c.new_socket()
        for i, packet in enumerate((first, keepalive)):
            c.sock.send(packet)
            time.sleep(0.5)
            before = self.peer()
            self.assertTrue(before["endpoint"].endswith(f":{c.sock.getsockname()[1]}"), before["endpoint"])
            attacker.send(packet)
            time.sleep(0.5)
            after = self.peer()
            self.assertEqual(after["endpoint"], before["endpoint"], f"replay {i} must not redirect the tunnel")
            self.assertEqual(after["rx_bytes"], before["rx_bytes"])
        self.assertEqual(c.receive()[20], 0)  # the answer to the original went to us
        self.assertTrue(c.ping(self.ip, dev, 11))
        # A client that really moved is followed.
        c.sock.close()
        c.sock = attacker
        self.assertTrue(c.ping(self.ip, dev, 12))
        self.assertTrue(self.peer()["endpoint"].endswith(f":{attacker.getsockname()[1]}"))

    def test_4_access_rules_and_blocking(self):
        c, key = self.client, self.peer()["pubkey"]
        dev = self.state()["device"]["tunnel_ip"]
        self.assertEqual(self.http("POST", "/api/peers/update", {"pubkey": key, "acl": "tcp:10.0.2.2:22"})[0], 200)
        self.assertFalse(c.ping(self.ip, "10.0.2.2", 20))
        self.assertGreaterEqual(self.peer()["denied"], 1)
        self.assertEqual(self.http("POST", "/api/peers/update", {"pubkey": key, "acl": ""})[0], 200)
        self.assertTrue(c.ping(self.ip, "10.0.2.2", 21))
        self.assertEqual(self.http("POST", "/api/peers/disable", {"pubkey": key})[0], 200)
        self.assertFalse(c.ping(self.ip, dev, 22), "blocking cuts the live session")
        self.assertFalse(c.handshake())
        self.assertEqual(self.http("POST", "/api/peers/enable", {"pubkey": key})[0], 200)
        self.until("handshake", c.handshake)
        self.assertTrue(c.ping(self.ip, dev, 23))

    def test_5_invites(self):
        links = []
        for _ in range(2):
            st, r = self.http("POST", "/api/invites", {"name": "phone"})
            self.assertEqual(st, 200, r)
            links.append(p2ptun_proto.parse_invite(r["link"]))  # refuses a link without a complete secret
        self.assertNotEqual(links[0]["secret"], links[1]["secret"])
        self.assertEqual(links[0]["cfg"]["device"]["wg_pub"], self.state()["device"]["wg_pub"])
        self.assertEqual(self.http("POST", "/api/invites/revoke", {"id": r["id"]})[0], 200)
        self.assertEqual([i["state"] for i in self.state()["invites"]], ["revoked", "pending"])

    def announce_prefix(self, prefix):
        """What a router sends after the provider changed the prefix. The old one just isn't announced any more,
        so its lifetime runs down (here: QEMU announces 4 h, this one 5 h)."""
        src, dst = (ipaddress.ip_address(a).packed for a in ("fe80::2", "ff02::1"))
        icmp = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + \
            struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 86400, 18000, 0) + ipaddress.ip_address(prefix).packed
        data = src + dst + struct.pack("!II", len(icmp), 58) + icmp
        total = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        icmp = icmp[:2] + struct.pack("!H", ~total & 0xFFFF) + icmp[4:]
        self.lan.sendto(bytes.fromhex("333300000001" "525600000002" "86dd") + struct.pack("!IHBB", 6 << 28, len(icmp), 58, 255)
                        + src + dst + icmp, ("127.0.0.1", self.lan_port))

    def test_5_fixed_name(self):
        def ddns(**body):
            return self.http("POST", "/api/ddns", body)

        def device():
            return self.state()["device"]
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeDynDns)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        seen, name, secret = FakeDynDns.seen, "myhome.p2ptun.invalid", "s3cret &token"
        base = f"http://10.0.2.2:{server.server_port}"
        good = {"host": name, "user": "me", "secret": secret, "url": base + "/nic/update?hostname={host}&myip={ips}"}

        self.until("a public IPv6 address", lambda: device()["public_ep6"])
        for change in ({"host": None}, {"secret": ""}, {"host": "bad host.net"}, {"url": ""}, {"url": good["url"] + "\r\nX: y"},
                       {"url": base + "/update?hostname={host}"}, {"user": ""}, {"secret": "x" * 129}, {"url": base + "/" + "x" * 200 + "{ips}"}):
            st, r = ddns(**{**good, **change})
            self.assertEqual(st, 400, (change, r))
        session, type(self).cookie = self.cookie, None
        self.assertEqual(ddns(**good)[0], 401)
        type(self).cookie = session
        self.assertEqual((device()["ddns_status"], seen), ("off", []))

        self.assertEqual(ddns(**good)[0], 200)
        self.until("the first update", lambda: seen)
        ip6 = device()["public_ep6"][1:].split("]")[0]
        self.assertTrue(ip6.lower().startswith("2001:db8:a:"), ip6)
        self.assertEqual(seen[0]["path"], f"/nic/update?hostname={name}&myip={ip6}")
        self.assertEqual(base64.b64decode(seen[0]["auth"].split()[1]).decode(), "me:" + secret)
        self.assertTrue(seen[0]["agent"].startswith("p2ptun-ESP32/"))
        self.until("the name to be used", lambda: device()["ddns_ep"] == name + ":51820")
        self.assertNotIn("s3cret", json.dumps(self.state()), "the password must never leave the device again")
        self.assertNotIn("s3cret", self.log())

        # The provider changes the prefix while the board stays connected.
        self.announce_prefix("2001:db8:b::")
        self.until("the new address", lambda: device()["public_ep6"].lower().startswith("[2001:db8:b:"))
        self.assertEqual(device()["ddns_ep"], "", "the name is not handed out while it's outdated")
        self.until("the second update", lambda: len(seen) > 1, 100)  # at most one a minute
        self.assertIn("myip=2001:db8:b:", seen[1]["path"].lower())
        self.until("the name to be used", lambda: device()["ddns_ep"] == name + ":51820")

        # The saved password goes only where it went before.
        self.assertEqual(ddns(**{**good, "secret": "", "url": base + "/other?x={token}&ip={ips}"})[0], 400)
        self.assertEqual(ddns(**{**good, "secret": "", "user": "other"})[0], 400)
        # Redirects aren't followed, and errors in a "200 OK" are noticed.
        for status, reply, shown in ((302, "", "HTTP 302"), (200, "badauth", "badauth"), (200, "911", "trouble (911)")):
            FakeDynDns.status, FakeDynDns.reply = status, reply
            self.assertEqual(ddns(**{**good, "secret": ""})[0], 200)
            self.until("the failure to show", lambda: shown in device()["ddns_status"])
            self.assertEqual(device()["ddns_ep"], "")
        self.assertEqual(len(seen), 5)
        # Another service, with the token in the URL.
        FakeDynDns.reply = "OK"
        self.assertEqual(ddns(host=name, secret=secret, url=base + "/update?domains={label}&token={token}&ip={ipv4}&ipv6={ipv6}")[0], 200)
        self.until("the update", lambda: len(seen) > 5)
        q = {k: v[0] for k, v in parse_qs(urlsplit(seen[5]["path"]).query).items()}
        self.assertEqual((q["domains"], q["token"], sorted(q), seen[5]["auth"]), ("myhome", secret, ["domains", "ipv6", "token"], None))
        self.assertNotIn("s3cret", json.dumps(self.state()))

        self.assertEqual(ddns(host="")[0], 200)
        self.assertEqual(device()["ddns_status"], "off")
        self.assertEqual(ddns(**{**good, "secret": ""})[0], 400, "switching it off forgets the password")

    def test_5_wake_on_lan(self):
        mac = "aa:bb:cc:dd:ee:01"
        for action in ("add", "wake", "delete"):
            self.assertEqual(self.http("POST", "/api/wol", {"action": action, "mac": mac, "name": "nas"})[0], 200, action)
        self.assertEqual(self.state()["wol"], [])

    def test_6_hostile_requests(self):
        self.assertEqual(self.http("POST", "/api/login", raw="[" * 1000)[0], 400)
        self.assertEqual(self.http("POST", "/api/login", raw="x" * 5000)[0], 413)
        head = b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
        for name, start, drip in (("stalled body", head % 100 + b"{", b""), ("dripped headers", b"GET / HTTP/1.1\r\nX: ", b"a"),
                                  ("dripped body", head % 1000, b"a")):
            with self.subTest(name), socket.create_connection(("127.0.0.1", self.web)) as s:
                stop = threading.Event()

                def send():
                    s.sendall(start)
                    while drip and not stop.wait(2):
                        try:
                            s.sendall(drip)
                        except OSError:
                            return
                t = threading.Thread(target=send)
                t.start()
                time.sleep(0.5)
                try:
                    self.assertEqual(self.http("GET", "/api/state", timeout=20)[0], 200, "one client must not block the others")
                finally:
                    stop.set()
                    t.join()

    def test_7_password_guessing(self):
        session, type(self).cookie = self.cookie, None
        for _ in range(12):
            st, _ = self.http("POST", "/api/login", {"password": "wrong password"})
        self.assertEqual(st, 429)
        self.assertEqual(self.http("GET", "/api/state")[1], {"mode": "login"})
        type(self).cookie = session
        events = [e["m"] for e in self.state()["events"] if "login failed" in e["m"]]
        self.assertLessEqual(len(events), 6, "a lockout is logged once")
        self.assertNotIn("Guru Meditation", self.log())
        self.assertNotIn("abort()", self.log())

    def test_8_session_expires(self):
        self.until("the session to expire", lambda: not self.peer()["up"], 240)

    def test_9_change_wifi(self):
        def wifi(ssid, password="new-password"):
            return self.http("POST", "/api/wifi", {"ssid": ssid, "wifi_pass": password})

        def mode():
            return self.http("GET", "/api/state", timeout=5)[1]["mode"]

        def login():
            self.until("the admin page", lambda: mode() == "login", 90)
            type(self).cookie = None
            self.assertEqual(self.http("POST", "/api/login", {"password": PASSWORD})[0], 200)
            return self.state()

        # With a login, from the admin page
        session, type(self).cookie = self.cookie, None
        self.assertEqual(wifi("other")[0], 401)
        self.assertEqual(self.http("POST", "/api/recovery-code", {})[0], 401)
        type(self).cookie = session
        for bad in (("", "new-password"), ("x" * 33, "new-password"), ("other", "short")):
            self.assertEqual(wifi(*bad)[0], 400, bad)
        code = self.http("POST", "/api/recovery-code", {})[1]
        self.assertRegex(code["code"], r"^[a-z2-9]{12}$")
        self.assertNotIn(code["code"], json.dumps(self.state()))
        before = self.state()["device"]
        self.assertEqual(wifi("other")[0], 200)
        self.restarted()
        after = login()
        self.assertEqual((after["device"]["wifi_ssid"], after["device"]["wg_pub"]), ("other", before["wg_pub"]))

        # A network that can't be joined: back to the previous one, by itself
        self.assertEqual(wifi("unreachable")[0], 200)
        self.restarted()
        self.restarted(90)
        after = login()
        self.assertEqual(after["device"]["wifi_ssid"], "other")
        self.assertTrue(any("'unreachable' could not be joined" in e["m"] for e in after["events"]), after["events"])

        # Without a login, after pressing the button on the device
        self.assertEqual(self.http("POST", "/test/button", {})[0], 200)
        self.restarted()
        self.until("the recovery page", lambda: mode() == "recovery")
        self.assertIn(code["code"], self.log())  # the password of the recovery Wi-Fi
        self.assertEqual(self.http("GET", "/api/state")[1], {"mode": "recovery", "ssid": "other", "failed": ""})
        for path in ("/api/peers/add", "/api/peers/config", "/api/recovery-code", "/api/ddns", "/api/setup", "/api/login", "/api/invites", "/api/reboot"):
            self.assertEqual(self.http("POST", path, {})[0], 403, path + ": nothing but the Wi-Fi settings")
        self.assertEqual(wifi("unreachable")[0], 200)
        self.restarted()
        self.restarted(90)
        self.until("the recovery page again", lambda: mode() == "recovery")
        self.assertEqual(self.http("GET", "/api/state")[1]["failed"], "unreachable")
        self.assertEqual(wifi("third")[0], 200)
        self.restarted()
        after = login()
        self.assertEqual((after["device"]["wifi_ssid"], after["device"]["wg_pub"]), ("third", before["wg_pub"]))


if __name__ == "__main__":
    unittest.main(failfast=True)
