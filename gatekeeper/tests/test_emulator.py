"""End to end: boots the firmware in QEMU, sets it up with gatekeeper.py, then approves, refuses and attacks.

Build first:
    idf.py -B build-emulator -D SDKCONFIG=build-emulator/sdkconfig \\
        -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.emulator" build
Needs `pip install -r requirements.txt "esptool<5"` and qemu-system-xtensa (idf_tools.py install qemu-xtensa).
QEMU has no Wi-Fi radio and no button: the emulator build uses Ethernet and takes presses from the serial port.
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD, TOOL = ROOT / "build-emulator", str(ROOT / "gatekeeper.py")
QEMU = shutil.which("qemu-system-xtensa")
sys.path.insert(0, str(ROOT))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(QEMU and (BUILD / "gatekeeper.bin").exists(), "emulator build or QEMU missing")
class TestEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name)
        flash = cls.dir / "flash.bin"
        subprocess.run([sys.executable, "-m", "esptool", "--chip", "esp32", "merge_bin", "--fill-flash-size", "4MB",
                        "-o", str(flash), "@flash_args"], cwd=BUILD, check=True, capture_output=True)
        cls.web, cls.serial = free_port(), free_port()
        cls.command = [QEMU, "-machine", "esp32", "-display", "none", "-monitor", "none", "-serial", f"tcp:127.0.0.1:{cls.serial},server=on,wait=off",
                       "-drive", f"file={flash},if=mtd,format=raw", "-global", "driver=timer.esp32.timg,property=wdt_disable,value=true",
                       "-nic", f"user,model=open_eth,hostfwd=tcp:127.0.0.1:{cls.web}-:80"]
        cls.env = {**os.environ, "GATEKEEPER_CONFIG": str(cls.dir / "c.json"), "GATEKEEPER_WIFI_PASSWORD": "wifi password", "http_proxy": "http://127.0.0.1:9"}
        cls.qemu = subprocess.Popen(cls.command)
        cls.addClassCleanup(cls.power_off)

    @classmethod
    def power_off(cls):
        cls.qemu.kill()
        cls.qemu.wait()

    def tool(self, *args, stdin=None):
        return subprocess.Popen([sys.executable, TOOL, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)

    def finish(self, p, stdin=None, timeout=40):
        out, err = p.communicate(stdin, timeout=timeout)
        return p.returncode, out, err

    def http(self, method, path, headers=(), body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.web, timeout=10)
        try:
            c.request(method, path, body, dict(headers))
            r = c.getresponse()
            return r.status, r.read().decode()
        finally:
            c.close()

    def current(self):
        return json.loads(self.http("GET", "/current", {"X-View": self.view})[1])

    def waiting(self, text):
        end = time.time() + 15
        while time.time() < end:
            c = self.current()
            if c["state"] == "waiting" and text in c["text"]:
                return c
            time.sleep(0.2)
        self.fail(f"the board doesn't show {text!r}: {c}")

    def press(self, ms, arm=2.3):
        time.sleep(arm)
        with socket.create_connection(("127.0.0.1", self.serial)) as s:
            s.sendall(f"\npress {ms}\n".encode())
            time.sleep(0.3)

    # --- the story, in order ---
    def test_1_setup(self):
        rc, out, err = self.finish(self.tool("setup", "--ssid", "My Wi-Fi", "--port", f"socket://127.0.0.1:{self.serial}"), timeout=90)
        self.assertEqual(rc, 0, out + err)
        path = Path(self.env["GATEKEEPER_CONFIG"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        config = json.loads(path.read_text())
        self.assertEqual(config["hosts"], ["gatekeeper.local", "10.0.2.15"])
        type(self).view = out.split("10.0.2.15/#")[1].split()[0]
        self.assertNotIn(self.view, path.read_text())
        type(self).config = {**config, "hosts": [f"127.0.0.1:{self.web}"]}
        path.write_text(json.dumps(self.config))
        rc, out, err = self.finish(self.tool("setup", "--ssid", "Other", "--port", f"socket://127.0.0.1:{self.serial}"))
        self.assertEqual(rc, 1)
        self.assertIn("already set up", err)
        self.assertEqual(self.current()["state"], "idle")

    def test_2_approve(self):
        marker = self.dir / "ran"
        p = self.tool("run", "--", "touch", str(marker))
        self.waiting(f"touch {marker}")
        time.sleep(1)
        self.assertFalse(marker.exists())
        self.press(300)
        self.assertEqual(self.finish(p)[0], 0)
        self.assertTrue(marker.exists())
        self.assertEqual(self.current()["state"], "approved")

    def test_3_receipts(self):
        nonce = "0f" * 16
        p = self.tool("ask", "Deploy “v2”?\nSecond line", "--nonce", nonce)
        self.assertEqual(self.waiting("Deploy")["text"], "Deploy “v2”?\nSecond line")
        self.press(300)
        rc, out, err = self.finish(p)
        self.assertEqual(rc, 0, err)
        type(self).counter = json.loads(out)["counter"]
        ok = ("verify", "-", "--public-key", self.config["public_key"], "--nonce", nonce)
        self.assertEqual(self.finish(self.tool(*ok), out)[0], 0)
        self.assertEqual(self.finish(self.tool(*ok, "--text", "Deploy v3?"), out)[0], 1)
        self.assertEqual(self.finish(self.tool(*ok), out.replace("v2", "v3"))[0], 1)

    def test_4_refuse(self):
        marker = self.dir / "ran2"
        p = self.tool("run", "--", "touch", str(marker))
        self.waiting("ran2")
        self.press(2000)
        rc, _, err = self.finish(p)
        self.assertEqual((rc, marker.exists()), (1, False))
        self.assertIn("refused on the board", err)
        rc, _, err = self.finish(self.tool("run", "--timeout", "6", "--", "touch", str(marker)))
        self.assertEqual((rc, marker.exists()), (1, False))
        self.assertIn("nobody pressed the button", err)

    def test_5_claude_code_hook(self):
        def call(command):
            return json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/project"})
        self.assertEqual(self.finish(self.tool("hook"), call("ls")), (0, "", ""))
        for ms, want in ((300, None), (2000, "deny")):
            result = []
            t = threading.Thread(target=lambda: result.append(self.finish(self.tool("hook"), call(f"git push origin main #{ms}"))))
            t.start()
            self.assertIn("/project", self.waiting(f"#{ms}")["text"])
            self.press(ms)
            t.join()
            rc, out, err = result[0]
            self.assertEqual((rc, err), (0, ""))
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else None, want)

    def test_6_attacks(self):
        token, good = self.config["token"], {"X-Nonce": "aa" * 16, "X-Timeout": "30"}
        self.assertEqual(self.http("GET", "/current")[0], 401)
        self.assertEqual(self.http("GET", "/current", {"X-View": self.view[:-1]})[0], 401)
        self.assertEqual(self.http("GET", "/current", {"X-View": token})[0], 401)
        self.assertEqual(self.http("POST", "/ask", good, "x")[0], 401)
        self.assertEqual(self.http("POST", "/ask", {**good, "X-Token": self.view}, "x")[0], 401)
        for change, body in (({"X-Nonce": "zz" * 16}, "x"), ({"X-Nonce": ""}, "x"), ({"X-Timeout": "0"}, "x"), ({"X-Timeout": "301"}, "x"),
                             ({"X-Timeout": "-5"}, "x"), ({}, ""), ({}, "x" * 4001), ({}, "good\0evil")):
            self.assertEqual(self.http("POST", "/ask", {**good, "X-Token": token, **change}, body)[0], 400, (change, body[:9]))
        self.assertNotEqual(self.current()["state"], "waiting")
        # A second request can't slip in front of the first, and a press right after a request appears doesn't count.
        p = self.tool("ask", "first", "--timeout", "15")
        self.waiting("first")
        self.press(300, arm=0)
        self.assertEqual(self.http("POST", "/ask", {**good, "X-Token": token}, "second")[0], 409)
        self.assertEqual(json.loads(self.http("GET", "/result", {"X-Token": token, "X-Nonce": "aa" * 16})[1]), {"state": "unknown"})
        self.assertEqual(self.waiting("first")["text"], "first")
        self.press(300)
        self.assertEqual(self.finish(p)[0], 0)

    def test_7_fake_board(self):
        """Somebody in the network answers in the board's place."""
        import http.server
        test = self

        class Fake(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.reply({"state": "waiting"})

            def do_GET(self):
                self.reply({"state": "approved", "counter": 1, "signature": test.old["signature"]})

            def reply(self, j):
                b = json.dumps(j).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass
        p = self.tool("ask", "real")
        self.waiting("real")
        self.press(300)
        test.old = json.loads(self.finish(p)[1])
        srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        path = Path(self.env["GATEKEEPER_CONFIG"])
        path.write_text(json.dumps({**self.config, "hosts": [f"127.0.0.1:{srv.server_port}"]}))
        self.addCleanup(path.write_text, json.dumps(self.config))
        rc, _, err = self.finish(self.tool("ask", "real"))
        self.assertEqual(rc, 1)
        self.assertIn("signature is wrong", err)

    def test_8_power_cut(self):
        p = self.tool("ask", "interrupted")
        self.waiting("interrupted")
        self.power_off()
        type(self).qemu = subprocess.Popen(self.command)
        rc, _, err = self.finish(p)
        self.assertEqual(rc, 1, err)
        end = time.time() + 30
        while True:
            try:
                self.assertEqual(self.current()["state"], "idle")
                break
            except (OSError, http.client.HTTPException):
                self.assertLess(time.time(), end)
                time.sleep(0.5)
        p = self.tool("ask", "same key after the restart")
        self.waiting("same key")
        self.press(300)
        rc, out, err = self.finish(p)
        self.assertEqual(rc, 0, err)
        self.assertGreater(json.loads(out)["counter"], self.counter)


if __name__ == "__main__":
    unittest.main(failfast=True)
