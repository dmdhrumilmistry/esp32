"""Portable detection, alerting and MCP code (main/sn_*.c), built for the host with ASan + UBSan."""
import json
import os
import random
import subprocess
import unittest
from pathlib import Path

HOST = Path(__file__).resolve().parent / "host" / "sn_host"
A, B, C = "02:00:00:00:00:0a", "00:11:22:33:44:55", "00:aa:bb:cc:dd:ee"


def run(*args, stdin="", check=True):
    r = subprocess.run([str(HOST), *args], input=stdin, capture_output=True, text=True)
    if "Sanitizer" in r.stderr or "runtime error" in r.stderr:
        raise AssertionError(r.stderr)
    if check and r.returncode:
        raise AssertionError(f"rc={r.returncode} {r.stderr}")
    return r.stdout


def lines(cmd, ops):
    return run(cmd, stdin="\n".join(" ".join(map(str, o)) for o in ops) + "\n").splitlines()


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def ip(s):
    return bytes(map(int, s.split(".")))


def arp(sender=B, sip="192.168.1.9", op=2, htype=1):
    return (b"\xff" * 6 + mac(sender) + b"\x08\x06" + htype.to_bytes(2, "big") + b"\x08\x00\x06\x04" +
            op.to_bytes(2, "big") + mac(sender) + ip(sip) + b"\0" * 6 + ip("192.168.1.1"))


def tcp(flags=0x02, dport=23, options=b"", frag=0, proto=6, version=4):
    ihl = 5 + len(options) // 4
    iph = bytes([version << 4 | ihl, 0, 0, 40, 0, 0]) + frag.to_bytes(2, "big") + bytes([64, proto, 0, 0])
    return (mac(A) + mac(B) + b"\x08\x00" + iph + ip("192.168.1.9") + ip("192.168.1.50") + options +
            (4444).to_bytes(2, "big") + dport.to_bytes(2, "big") + b"\0" * 8 + bytes([0x50, flags]) + b"\0" * 6)


def dot11(fc, dst="ff:ff:ff:ff:ff:ff", bssid=C):
    return bytes([fc, 0, 0, 0]) + mac(dst) + mac(bssid) + mac(bssid) + b"\0\0" + b"\x07\0"


class TestFrames(unittest.TestCase):
    def test_arp(self):
        for op in (1, 2):
            self.assertEqual(run("arp", arp(op=op).hex()).split(), [B, "192.168.1.9"])
        for bad in (arp(op=3), arp(htype=6), arp(sip="0.0.0.0"), arp("ff:ff:ff:ff:ff:ff"), arp("00:00:00:00:00:00"),
                    arp()[:41], b""):
            self.assertEqual(run("arp", bad.hex()).strip(), "none")

    def test_syn(self):
        want = [B, "192.168.1.9", "192.168.1.50", "23"]
        self.assertEqual(run("syn", tcp().hex()).split(), want)
        self.assertEqual(run("syn", tcp(options=b"\x01" * 40).hex()).split(), want)
        for bad in (tcp(0x12), tcp(0x10), tcp(0x04), tcp(frag=1), tcp(proto=17), tcp(version=6), tcp()[:47]):
            self.assertEqual(run("syn", bad.hex()).strip(), "none")

    def test_deauth(self):
        self.assertEqual(run("deauth", dot11(0xC0).hex()).split(), ["deauth", "ff:ff:ff:ff:ff:ff", C])
        self.assertEqual(run("deauth", dot11(0xA0, A).hex()).split(), ["disassoc", A, C])
        for bad in (dot11(0x80), dot11(0xC4), dot11(0xC0)[:23]):
            self.assertEqual(run("deauth", bad.hex()).strip(), "none")

    def test_mutated_frames_never_read_out_of_bounds(self):
        rnd = random.Random(1)
        for _ in range(150):
            kind, f = rnd.choice([("arp", arp()), ("syn", tcp(options=b"\x01" * 8)), ("deauth", dot11(0xC0))])
            f = bytearray(f[:rnd.randrange(len(f) + 1)])
            for _ in range(rnd.randrange(4)):
                if f:
                    f[rnd.randrange(len(f))] = rnd.randrange(256)
            run(kind, bytes(f).hex())

    def test_text(self):
        self.assertEqual(run("mac", "AA:bb:00:11:22:33").split(), ["aa:bb:00:11:22:33", "1"])
        self.assertEqual(run("mac", B).split()[1], "0")
        for bad in ("", "aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:fg", B + "0"):
            self.assertEqual(subprocess.run([str(HOST), "mac", bad], capture_output=True).returncode, 3)
        self.assertEqual(run("sanitize", 'Caf\u00e9"\n\x1b[1m'.encode().hex()), 'Caf??"??[1m\n')
        self.assertEqual(len(run("sanitize", "41" * 40).strip()), 32)


class TestDetect(unittest.TestCase):
    def test_mute(self):
        out = lines("mute", [(1, 0), (1, 10), (1, 599), (2, 599), (1, 600), (1, 601)])
        self.assertEqual(out, ["1 0", "0 0", "0 0", "1 0", "1 2", "0 0"])

    def test_mute_forgets_the_oldest_when_full(self):
        out = lines("mute", [(k, k) for k in range(1, 17)] + [(99, 20), (16, 21), (1, 22)])
        self.assertEqual(out[-3:], ["1 0", "0 0", "1 0"])

    def test_rate(self):
        self.assertEqual(lines("rate", [(t,) for t in (0, 1, 2, 3, 4, 5, 6)]), list("0000100"))
        self.assertEqual(lines("rate", [(t,) for t in (0, 3, 6, 9, 12, 15)]), list("000000"))  # slow trickle
        self.assertEqual(lines("rate", [(t,) for t in [0] * 5 + [10] * 5]), list("0000100001"))

    def test_reports_are_capped_even_if_the_source_keeps_changing(self):
        out = lines("limit", [(k, 0) for k in (1, 1, 2, 3, 4, 5, 1)] + [(k, 3600) for k in (6, 7)])
        self.assertEqual(out, ["1", "0", "1", "1", "2", "0", "0", "1", "1"])
        out = lines("limit", [(k, k) for k in range(1, 1000)])
        self.assertEqual((out.count("1"), out.count("2")), (3, 1))

    def test_deauth_floods_are_counted_per_access_point(self):
        noise = [(f"00:00:00:00:{i >> 8:02x}:{i & 255:02x}", 0) for i in range(500)]
        ops = [x for i in range(5) for x in ([(C, 0)] + noise[i * 5:i * 5 + 5])]
        self.assertEqual(lines("flood", ops)[24], "1")
        self.assertEqual(lines("flood", noise), ["0"] * 500)

    def test_guessing_locks_out_only_the_guesser(self):
        ops = [(1, 0, 0)] * 5 + [(1, 1, 1), (2, 1, 0), (2, 2, 1), (1, 59, 1), (1, 60, 1)]
        self.assertEqual(lines("guess", ops), ["0"] * 5 + ["59", "0", "0", "1", "0"])

    def test_guessing_waits_get_longer(self):
        ops = [(1, 0, 0)] * 6 + [(1, 60, 0)] * 6 + [(1, 180, 0)] * 6
        self.assertEqual([o for o in lines("guess", ops) if o != "0"], ["60", "120", "240"])
        self.assertEqual(lines("guess", [(1, 0, 0)] * 5 + [(1, 60, 1)] + [(1, 61, 0)] * 6)[-1], "60")  # reset by a login

    def test_guessing_from_many_addresses(self):
        ops = [(7, 0, 1)] + [(1000 + i, 1, 0) for i in range(300)] + [(9, 2, 1), (7, 2, 1), (9, 3601, 1)]
        out = lines("guess", ops)
        self.assertEqual(out[1:101], ["0"] * 100)
        self.assertTrue(all(int(o) == 3600 for o in out[101:301]), "guessing must stop")
        self.assertEqual(out[-3:], ["3599", "0", "0"])  # strangers wait, a known address may log in

    def test_access_points(self):
        OK, LEARNED, UNKNOWN, WEAKER = 0, 1, 2, 3
        out = lines("ap", [(B, 0, 1), (B, 0, 0), (C, 0, 0), (C, 0, 0), (B, 1, 0), (A, 1, 1), (A, 0, 0)])
        self.assertEqual([int(o.split()[0]) for o in out], [LEARNED, OK, UNKNOWN, UNKNOWN, WEAKER, WEAKER, UNKNOWN])

    def test_flood_of_fake_access_points_keeps_trusted_ones(self):
        ops = [(B, 0, 1)] + [(f"00:00:00:00:01:{i:02x}", 0, 0) for i in range(40)] + [(B, 0, 0)]
        self.assertEqual(lines("ap", ops)[-1], "0 0")

    def test_gateway(self):
        gw = 0xC0A80101
        ops = [(gw, gw, B, 0), (gw, gw + 1, C, 1), (gw, gw, B, 2), (gw, gw, C, 3), (gw, gw, B, 4), (gw, gw, C, 1000),
               (gw, gw, C, 1900), (gw, gw, C, 1901), (gw, gw, B, 1902), (0, gw, C, 1903)]
        self.assertEqual(lines("gw", ops), list("0001011010"))

    def test_ports(self):
        self.assertEqual(run("ports", "22, 23").split(), ["2", "22", "23"])
        self.assertEqual(run("ports", " ").split(), ["0"])
        self.assertEqual(run("ports", "1,2,3,65535").split(), ["4", "1", "2", "3", "65535"])
        for bad in ("80", "22,22", "0", "65536", "1,2,3,4,5", "22,", ",22", "22 23", "-1", "ssh", "99999999999999999999"):
            self.assertEqual(run("ports", bad).split(), ["-1"], bad)


class TestDevices(unittest.TestCase):
    def test_learning_then_new(self):
        out = lines("dev", [(A, 1, 0, 1), (A, 2, 5, 0), (B, 3, 6, 0), (B, 3, 7, 0)])
        self.assertEqual(out, ["1 0 1", "0 0 1", "1 1 1", "0 1 1"])

    def test_address_flood_keeps_known_devices(self):
        ops = [(A, 1, 0, 1)] + [(f"00:00:00:00:{i >> 8:02x}:{i & 255:02x}", 1, i, 0) for i in range(1, 300)]
        out = lines("dev", ops + [(A, 1, 400, 0)])
        self.assertEqual(out[-1], "0 63 1")

    def test_full_of_known_devices(self):
        ops = [(f"00:00:00:00:00:{i:02x}", 1, 0, 1) for i in range(1, 65)] + [(A, 1, 1, 0)]
        self.assertEqual(lines("dev", ops)[-1], "2 0 64")  # says so instead of ignoring the device


class TestAlerts(unittest.TestCase):
    def test_batches_related_events(self):
        out = lines("alertq", [("take", 0), ("add", 1, 10, "one"), ("take", 11), ("add", 1, 12, "two"), ("take", 14), ("take", 99)])
        self.assertEqual(out, ["-1 ", "-1 ", "1 one|two", "-1 "])

    def test_budget_per_queue(self):
        ops = []
        for i in range(8):
            ops += [("add", 1, i * 10, f"noise{i}"), ("take", i * 10 + 5)]
        out = lines("alertq", ops + [("add", 0, 80, "login"), ("take", 85), ("take", 700), ("take", 705)])
        self.assertEqual([o[0] for o in out[:8]], list("11111---"))
        self.assertEqual(out[8:], ["0 login", "1 noise5|noise6|noise7", "-1 "])

    def test_flush_ignores_the_budget(self):
        self.assertEqual(lines("alertq", [("add", 0, 0, "login"), ("add", 1, 0, "noise"), ("flush", 0), ("take", 9), ("take", 9)]),
                         ["1 login", "1 noise", "-1 "])

    def test_overflow_is_reported(self):
        out = lines("alertq", [("add", 1, 0, "x" * 200)] * 5 + [("take", 9)])
        self.assertIn("(+3 more", out[0])

    def test_urls(self):
        self.assertEqual(run("url", "https://ntfy.sh/secret").split(), ["1", "ntfy.sh"])
        self.assertEqual(run("url", "https://10.0.0.1:8443/x").split(), ["1", "10.0.0.1"])
        for bad in ("http://ntfy.sh/x", "https://", "https://ntfy", "https://a.b/\r\nX: y", "https://u:p@ntfy.sh/x",
                    "https://.ab/x", "https://a.b/" + "x" * 200, "https://é.fr/"):
            self.assertEqual(run("url", bad).split(), ["0"], bad)

    def test_bodies(self):
        text = 'a "b" \\ c\nd'
        self.assertEqual(run("body", "https://ntfy.sh/x", text), text)
        self.assertEqual(json.loads(run("body", "https://hooks.slack.com/services/x", text)), {"text": text})
        self.assertEqual(json.loads(run("body", "https://discord.com/api/webhooks/x", text)), {"content": text})
        self.assertEqual(run("body", "https://discord.com.evil.example/x", text), text)


NEW, OLD = "2026-07-28", "2025-11-25"
META = {"io.modelcontextprotocol/protocolVersion": NEW, "io.modelcontextprotocol/clientCapabilities": {}}


def mcp(method, params=None, id=1, version="-", h_method="-", h_name="-", raw=None):
    body = {"jsonrpc": "2.0", "method": method}
    if id is not None:
        body["id"] = id
    if params is not None:
        body["params"] = params
    st, _, out = run("mcp", version, h_method, h_name, stdin=raw if raw is not None else json.dumps(body)).partition("\n")
    return int(st), json.loads(out) if out else None


def modern(method, params=None, **kw):
    p = {**(params or {}), "_meta": META}
    return mcp(method, p, **{"version": NEW, "h_method": method, "h_name": (params or {}).get("name", "-"), **kw})


class TestMcp(unittest.TestCase):
    def test_handshake(self):
        for want, got in ((OLD, OLD), ("2025-06-18", "2025-06-18"), ("2024-11-05", OLD), (NEW, OLD)):
            st, r = mcp("initialize", {"protocolVersion": want, "capabilities": {}, "clientInfo": {}})
            self.assertEqual((st, r["result"]["protocolVersion"]), (200, got))
            self.assertIn("tools", r["result"]["capabilities"])
        self.assertEqual(mcp("notifications/initialized", id=None), (202, None))
        self.assertEqual(mcp("ping", id="abc"), (200, {"jsonrpc": "2.0", "id": "abc", "result": {}}))

    def test_tools(self):
        for call in (mcp, modern):
            st, r = call("tools/list")
            tools = {t["name"]: t for t in r["result"]["tools"]}
            self.assertEqual(set(tools), {"get_security_status", "list_events", "list_devices", "list_wifi_networks"})
            self.assertTrue(all(t["annotations"]["readOnlyHint"] and t["inputSchema"]["type"] == "object" for t in tools.values()))
            st, r = call("tools/call", {"name": "list_events", "arguments": {"limit": 5, "min_severity": "alert"}})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(r["result"]["content"][0]["text"]), {"tool": 1, "limit": 5, "min": 2, "new": 0})
            self.assertFalse(r["result"]["isError"])

    def test_bad_arguments_are_explained_to_the_model(self):
        for args in ({"limit": 0}, {"limit": 65}, {"limit": 1.5}, {"limit": "5"}, {"min_severity": "x"}, {"nope": 1}, [1]):
            st, r = mcp("tools/call", {"name": "list_events", "arguments": args})
            self.assertTrue(r["result"]["isError"], args)

    def test_modern_envelope(self):
        st, r = modern("server/discover")
        self.assertEqual(st, 200)
        self.assertEqual(r["result"]["supportedVersions"][0], NEW)
        self.assertEqual((r["result"]["resultType"], r["result"]["cacheScope"]), ("complete", "public"))
        call = {"name": "get_security_status"}
        for kw in ({"version": "-"}, {"version": OLD}, {"h_method": "-"}, {"h_method": "tools/list"}, {"h_name": "-"}, {"h_name": "x"}):
            st, r = modern("tools/call", call, **kw)
            self.assertEqual((st, r["error"]["code"]), (400, -32020), kw)
        st, r = mcp("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": NEW}}, version=NEW, h_method="tools/list")
        self.assertEqual((st, r["error"]["code"]), (400, -32602))
        for m in ("initialize", "ping", "nope"):
            st, r = modern(m)
            self.assertEqual((st, r["error"]["code"]), (404, -32601))

    def test_errors(self):
        st, r = mcp("tools/list", version="2099-01-01")
        self.assertEqual((st, r["error"]["code"], r["error"]["data"]["requested"]), (400, -32022, "2099-01-01"))
        self.assertEqual(mcp("tools/call", {"name": "reboot"})[1]["error"]["code"], -32602)
        self.assertEqual(mcp("tools/call")[1]["error"]["code"], -32602)
        self.assertEqual(mcp("nope")[1]["error"]["code"], -32601)
        self.assertEqual(mcp("", raw="{")[1]["error"]["code"], -32700)
        for raw in ("[]", "1", "null", '{"method":"ping","id":1}', '{"jsonrpc":"2.0","id":1}',
                    '{"jsonrpc":"2.0","id":{},"method":"ping"}', '{"jsonrpc":"2.0","id":null,"method":"ping"}'):
            st, r = mcp("", raw=raw)
            self.assertEqual((st, r["error"]["code"]), (400, -32600), raw)


if __name__ == "__main__":
    unittest.main()
