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
DDNS_PORT = 18053  # CONFIG_P2PTUN_DDNS_URL in sdkconfig.emulator


class FakeDynv6(http.server.BaseHTTPRequestHandler):
    seen, status = [], 200

    def do_GET(self):
        self.seen.append({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})
        self.send_response(self.status)
        if self.status == 302:
            self.send_header("Location", f"http://10.0.2.2:{DDNS_PORT}/elsewhere?hostname=redirected")
        self.end_headers()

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
        # QEMU leaves the ESP32's timer interrupt pending across a software restart, which crashes ESP-IDF's
        # start-up code before the application runs. So wait for the restart, then switch it off and on.
        self.until("the restart", lambda: self.log().count("rst:0x") > 1)
        self.power_off()
        type(self).qemu = subprocess.Popen(self.command)
        self.online()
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
        server = http.server.ThreadingHTTPServer(("127.0.0.1", DDNS_PORT), FakeDynv6)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        seen, name, token = FakeDynv6.seen, "myhome.dynv6.net", "secret-token-123"

        self.until("a public IPv6 address", lambda: self.state()["device"]["public_ep6"])
        for body in ({}, {"host": name}, {"host": name, "token": ""}, {"host": name, "token": "x&ipv4=1.2.3.4"},
                     {"host": "bad host.net", "token": token}, {"host": "a.net&token=y", "token": token}):
            self.assertEqual(ddns(**body)[0], 400, body)
        session, type(self).cookie = self.cookie, None
        self.assertEqual(ddns(host=name, token=token)[0], 401)
        type(self).cookie = session
        self.assertEqual(self.state()["device"]["ddns_status"], "off")
        self.assertEqual(seen, [])

        self.assertEqual(ddns(host=name, token=token)[0], 200)
        self.until("the first update", lambda: seen)
        ip6 = self.state()["device"]["public_ep6"][1:].split("]")[0]
        self.assertTrue(ip6.lower().startswith("2001:db8:a:"), ip6)
        self.assertEqual(seen, [{"hostname": name, "token": token, "ipv4": "-", "ipv6": ip6}])
        self.until("the name to be used", lambda: self.state()["device"]["ddns_ep"] == name + ":51820")
        self.assertNotIn(token, json.dumps(self.state()), "the token must never leave the device again")
        self.assertNotIn(token, self.log())

        # The provider changes the prefix while the board stays connected.
        self.announce_prefix("2001:db8:b::")
        self.until("the new address", lambda: self.state()["device"]["public_ep6"].lower().startswith("[2001:db8:b:"))
        self.assertEqual(self.state()["device"]["ddns_ep"], "", "the name is not handed out while it's outdated")
        self.until("the second update", lambda: len(seen) > 1, 100)  # at most one a minute
        self.assertTrue(seen[1]["ipv6"].lower().startswith("2001:db8:b:"), seen[1])
        self.until("the name to be used", lambda: self.state()["device"]["ddns_ep"] == name + ":51820")

        # A new name keeps the saved token. A redirect must not carry the token away.
        FakeDynv6.status = 302
        self.assertEqual(ddns(host="other.dynv6.net", token="")[0], 200)
        self.until("the failure to show", lambda: "no answer" in self.state()["device"]["ddns_status"])
        self.assertEqual([s["hostname"] for s in seen], [name, name, "other.dynv6.net"])
        self.assertEqual((seen[2]["token"], self.state()["device"]["ddns_ep"]), (token, ""))
        FakeDynv6.status = 401
        self.assertEqual(ddns(host=name, token="wrong-token")[0], 200)
        self.until("the refusal to show", lambda: "refused" in self.state()["device"]["ddns_status"])

        self.assertEqual(ddns(host="")[0], 200)
        self.assertEqual(self.state()["device"]["ddns_status"], "off")
        self.assertEqual(ddns(host=name)[0], 400, "switching it off forgets the token")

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


if __name__ == "__main__":
    unittest.main(failfast=True)
