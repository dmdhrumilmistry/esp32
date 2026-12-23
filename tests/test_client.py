"""Desktop client (client/p2ptun.py): validation of what the device sends, and the `up` loop with fake tools."""
import argparse
import base64
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "client"))
import p2ptun  # noqa: E402
import p2ptun_proto as proto  # noqa: E402

KEY = proto.b64(proto.wg_pubkey(b"\x07" * 32))
DEVICE = {"wg_pub": KEY, "nostr_pub": "ab" * 32, "tunnel_ip": "10.77.0.1", "routes": ["192.168.1.0/24"]}
CFG = {"private_key": proto.b64(b"\x08" * 32), "address": "10.77.0.2/32", "device": DEVICE, "relays": ["wss://r.example"]}
EVIL = "\n[Interface]\nPostUp = touch /tmp/owned"
ACK = {"ep": "198.51.100.20:51820", "via": "upnp", "lan": "192.168.1.50:51820", "pub_ip": "198.51.100.20"}
AWAY, HOME = ("203.0.113.9:51821", "10.1.1.5:51821"), ("198.51.100.20:51821", "192.168.1.7:51821")


class TestValidation(unittest.TestCase):
    def test_config_injection_is_refused(self):
        bad = [("tunnel_ip", "10.77.0.1" + EVIL), ("tunnel_ip", ""), ("tunnel_ip", "300.1.1.1"), ("routes", ["192.168.1.0/24" + EVIL]),
               ("routes", ["x"]), ("routes", "192.168.1.0/24"), ("routes", [None]), ("nostr_pub", "zz"), ("wg_pub", KEY + EVIL)]
        for field, value in bad:
            dev = {**DEVICE, field: value}
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    proto.check_device(dev)
                invite = {"v": 1, "secret": "BQUFBQUFBQUFBQUFBQUFBQ", "device": dev, "relays": ["wss://r.example"]}
                blob = base64.urlsafe_b64encode(json.dumps(invite).encode()).decode().rstrip("=")
                with self.assertRaises(ValueError):
                    proto.parse_invite("https://x.example/#p2ptun=" + blob)
        for address in ("10.77.0.2/32" + EVIL, "10.77.0.2", "10.77.0.2/24", None):
            with self.assertRaises(ValueError):
                proto.check_address(address)
        self.assertEqual(proto.check_device(DEVICE), DEVICE)

    def run_main(self, *argv):
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["p2ptun.py", *argv]), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
            p2ptun.main()
        self.assertEqual(e.exception.code, 1)
        return err.getvalue()

    def test_join_checks_and_explains(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "p2ptun.json"
            path.write_text(json.dumps({"private_key": CFG["private_key"]}))
            for blob in ("not json", "[]", json.dumps({**CFG, "address": "10.77.0.2/32" + EVIL}),
                         json.dumps({**CFG, "device": {**DEVICE, "routes": ["1.2.3.0/24" + EVIL]}})):
                self.assertTrue(self.run_main("-c", str(path), "join", blob).startswith("error: "))
            self.assertEqual(json.loads(path.read_text()), {"private_key": CFG["private_key"]})
            self.assertIn("not a p2ptun invite", self.run_main("-c", str(path), "pair", "nonsense"))

    def test_no_terminal_escapes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            p2ptun.log("relay says \x1b]0;owned\x07 \x9b2J")
        self.assertNotRegex(out.getvalue()[:-1], r"[\x00-\x1f\x7f-\x9f]")


class TestResolve(unittest.TestCase):
    def conf(self, me, away=False):
        with tempfile.TemporaryDirectory() as d:
            cfg, out = Path(d) / "c.json", Path(d) / "p2ptun.conf"
            cfg.write_text(json.dumps(CFG))
            args = argparse.Namespace(config=str(cfg), out=str(out), port=51821, stun=[], away=away)
            with mock.patch.object(p2ptun, "discover", return_value=me), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(p2ptun, "rendezvous", new=mock.AsyncMock(return_value=ACK)):
                p2ptun.cmd_resolve(args)
            return out.read_text()

    def test_away(self):
        c = self.conf(AWAY)
        self.assertIn("Endpoint = 198.51.100.20:51820\nAllowedIPs = 10.77.0.1/32, 192.168.1.0/24", c)

    def test_on_the_device_network(self):
        c = self.conf(HOME)
        self.assertIn("only on the device's own network", c)
        # Routing the LAN into the tunnel would cut off the LAN, and the endpoint with it.
        self.assertIn("Endpoint = 192.168.1.50:51820\nAllowedIPs = 10.77.0.1/32\n", c)
        self.assertEqual(self.conf(HOME, away=True), self.conf(AWAY))


class TestUp(unittest.TestCase):
    """Runs cmd_up with a simulated clock, WireGuard and rendezvous."""

    def run_up(self, places, answers, handshake, seconds, fail=()):
        """places/answers: used one after the other by discover/rendezvous (the last one repeats).
        handshake(t): time of the latest handshake. fail: commands (as text) that fail."""
        t, ran, out, knocked = [1000.0], [], io.StringIO(), []

        def sleep(s):
            t[0] += s
            if t[0] - 1000 >= seconds:
                next(c.args[1] for c in p2ptun.signal.signal.call_args_list if c.args[0] == p2ptun.signal.SIGTERM)()

        def sh(*argv, input=None, check=True):
            cmd = " ".join(argv)
            ran.append(cmd)
            if any(f in cmd for f in fail):
                if check:
                    raise subprocess.CalledProcessError(1, argv, stderr="it failed")
                return subprocess.CompletedProcess(argv, 1, "", "File exists")
            return subprocess.CompletedProcess(argv, 0, f"{KEY}\t{int(handshake(t[0]))}\n" if "latest-handshakes" in cmd else "", "")

        def step(seq):
            v = seq.pop(0) if len(seq) > 1 else seq[0]
            if isinstance(v, BaseException):
                raise v
            return v

        async def rendezvous(cfg, ep, lan, timeout=0):
            knocked.append((ep, lan))
            return step(answers)

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            path.write_text(json.dumps(CFG))
            args = argparse.Namespace(config=str(path), port=51821, stun=[], iface="p2ptun0")
            with mock.patch.multiple(p2ptun, sh=sh, rendezvous=rendezvous, discover=lambda *a: step(places)), \
                    mock.patch.object(p2ptun.time, "sleep", sleep), mock.patch.object(p2ptun.time, "time", lambda: t[0]), \
                    mock.patch.object(p2ptun.signal, "signal"), mock.patch.object(p2ptun.os, "geteuid", return_value=0), \
                    mock.patch.object(p2ptun.shutil, "which", return_value="/bin/x"), \
                    mock.patch.object(p2ptun.sys, "platform", "linux"), contextlib.redirect_stdout(out):
                p2ptun.cmd_up(args)
        return ran, knocked, out.getvalue()

    def test_moving_from_home_to_another_network(self):
        ran, knocked, out = self.run_up([HOME, AWAY], [ACK], lambda t: 1002 if t < 1200 else t if t > 1260 else 1002, 300)
        self.assertEqual(knocked[:2], [HOME, AWAY], "a re-knock must send the current address")
        self.assertIn(f"wg set p2ptun0 peer {KEY} endpoint 192.168.1.50:51820 allowed-ips 10.77.0.1/32 persistent-keepalive 25", ran)
        self.assertIn(f"wg set p2ptun0 peer {KEY} endpoint 198.51.100.20:51820 allowed-ips 10.77.0.1/32,192.168.1.0/24 "
                      "persistent-keepalive 25", ran)
        lan_route = ran.index("ip route add 192.168.1.0/24 dev p2ptun0")
        self.assertGreater(lan_route, ran.index("wg set p2ptun0 listen-port 0"), "no LAN route while at home")
        self.assertFalse([c for c in ran if "route replace" in c])
        self.assertEqual(ran[0], "ip link del dev p2ptun0")  # left over from a crash
        self.assertEqual(ran[-1], "ip link del dev p2ptun0")
        self.assertEqual(out.count("connected ✔"), 2)

    def test_coming_home_removes_the_lan_route(self):
        ran, _, _ = self.run_up([AWAY, HOME], [ACK], lambda t: 1002, 260)
        self.assertLess(ran.index("ip route add 192.168.1.0/24 dev p2ptun0"), ran.index("ip route del 192.168.1.0/24 dev p2ptun0"))

    def test_failed_reknocks_are_retried(self):
        ran, knocked, out = self.run_up([AWAY, RuntimeError("STUN failed"), AWAY], [ACK, SystemExit(1), ACK], lambda t: 0, 260)
        self.assertGreaterEqual(len(knocked), 3)
        self.assertIn("re-knock failed (STUN failed)", out)
        self.assertNotIn("connected ✔", out)
        ports = [c for c in ran if "listen-port" in c and "private-key" not in c]
        self.assertEqual(ports, ["wg set p2ptun0 listen-port 0", "wg set p2ptun0 listen-port 51821"] * (len(ports) // 2))

    def test_old_handshake_is_not_a_connection(self):
        _, _, out = self.run_up([AWAY], [ACK], lambda t: 1002, 400)
        self.assertEqual(out.count("connected ✔"), 1)

    def test_an_existing_route_is_kept(self):
        _, _, out = self.run_up([AWAY], [ACK], lambda t: t, 20, fail=["route add 192.168.1.0/24"])
        self.assertIn("no route for 192.168.1.0/24", out)

    def test_interface_is_removed_when_setup_fails(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_up([AWAY], [ACK], lambda t: t, 20, fail=["address add"])


if __name__ == "__main__":
    unittest.main()
