"""End to end: boots the real p2ptun firmware in QEMU, connects to it with WireGuard and attacks it.

Build first:
    cd firmware && idf.py -B build-emulator -D SDKCONFIG=build-emulator/sdkconfig \\
        -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.emulator" build
Needs `pip install -r client/requirements.txt "esptool<5"` and qemu-system-xtensa (idf_tools.py install
qemu-xtensa). QEMU has no Wi-Fi radio and no internet, so Wi-Fi, relays, STUN and port mapping aren't covered.
"""
import base64
import http.client
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / "client")]
import p2ptun_proto  # noqa: E402
from wg_client import WgClient, ping  # noqa: E402

BUILD = Path(__file__).resolve().parents[1] / "firmware/build-emulator"
QEMU = shutil.which("qemu-system-xtensa")
PASSWORD = "correct horse battery"
JSON = {"Content-Type": "application/json"}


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
        cls.command = [QEMU, "-machine", "esp32", "-display", "none", "-monitor", "none", "-serial", f"file:{cls.serial}",
                       "-drive", f"file={flash},if=mtd,format=raw",
                       "-global", "driver=timer.esp32.timg,property=wdt_disable,value=true",
                       "-nic", f"user,model=open_eth,hostfwd=tcp:127.0.0.1:{cls.web}-:80,hostfwd=udp:127.0.0.1:{cls.wg}-:51820"]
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
