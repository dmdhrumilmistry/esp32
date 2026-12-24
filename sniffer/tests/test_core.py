"""Serial protocol, capture files and packet parsing. Run `make -C tests/host` first."""
import io
import random
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import sniff  # noqa: E402

HOST = str(HERE / "host/link_host")
AP, ME, ALL = b"\x00\xaa\xbb\xcc\xdd\x01", b"\x00\x11\x22\x33\x44\x55", b"\xff" * 6


def encode(records):
    return subprocess.run([HOST, "encode"], input=b"".join(struct.pack("<H", len(r)) + r for r in records), capture_output=True,
                          check=True).stdout


def host(*args):
    r = subprocess.run([HOST, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def frame(kind, flags, a1, a2, a3, body=b""):
    return bytes([kind, flags]) + b"\0\0" + a1 + a2 + a3 + b"\0\0" + body


def beacon(ssid, extra=b"", private=True):
    return frame(0x80, 0, ALL, AP, AP, b"\0" * 8 + b"\x64\0" + bytes([0x11 if private else 1, 0]) + bytes([0, len(ssid)]) + ssid + extra)


def rsn(*akms):
    return bytes([48, 16 + 4 * len(akms)]) + b"\1\0\0\x0f\xac\4\1\0\0\x0f\xac\4" + struct.pack("<H", len(akms)) + \
        b"".join(b"\0\x0f\xac" + bytes([a]) for a in akms) + b"\0\0"


def report(addr, data, kind=0, rssi=-50, count=1):
    one = bytes([0, kind]) + addr[::-1] + bytes([len(data)]) + data + struct.pack("b", rssi)
    return bytes([4, 0x3E, 2 + count * len(one), 2, count]) + one * count


class TestLink(unittest.TestCase):
    def test_every_record_survives(self):
        rnd = random.Random(1)
        recs = [bytes([1 + rnd.randrange(200)]) + (bytes(n) if n % 3 == 0 else b"\x07" * n if n % 3 == 1 else rnd.randbytes(n))
                for n in [*range(0, 20), *range(248, 262), *range(502, 516), 1551]]
        d, data, got = sniff.Decoder(), encode(recs), []
        for i in range(0, len(data), 7):
            got += d.feed(data[i:i + 7])
        self.assertEqual([bytes([ord(k)]) + r for k, r in got], recs)
        self.assertEqual(d.damaged, 0)

    def test_noise_costs_only_what_it_hits(self):
        d, a, b = sniff.Decoder(), encode([b"Wfirst"]), encode([b"Wsecond"])
        hit = bytearray(encode([b"Wdamaged"]))
        hit[4] ^= 1
        got = list(d.feed(b"rst:0x1 boot messages\r\n" + a + b"panic" + bytes(hit) + b))
        self.assertEqual(got, [("W", b"first"), ("W", b"second")])
        self.assertEqual(d.damaged, 3)
        rnd = random.Random(2)
        for _ in range(300):
            list(d.feed(rnd.randbytes(200)))
        self.assertEqual(list(d.feed(b"\0" + b)), [("W", b"second")])

    def test_commands(self):
        self.assertEqual(host("go", "go 1 1 8191 250 0"), "1 1 8191 250 0")
        self.assertEqual(host("go", "go 0 1 0 250 0"), "0 1 0 250 0")
        for bad in ("", "go", "go 1 1 1 250", "go 0 0 1 250 0", "go 1 0 0 250 0", "go 1 0 8192 250 0", "go 1 0 1 49 0", "go 1 0 1 60001 0",
                    "go 2 0 1 250 0", "go 1 0 1 250 2", "go 1 0 1 250 0 x", "go -1 0 1 250 0", "go 1 0 99999999999999999999999999 250 0"):
            self.assertIsNone(host("go", bad), bad)

    def test_contents_of_data_frames_are_left_out(self):
        secret = b"SECRET" * 10
        for kind, flags, head in ((0x08, 1, 24), (0x88, 1, 26), (0x88, 2, 26), (0x88, 3, 32), (0x88, 0x83, 36), (0x08, 0x41, 24)):
            f = frame(kind, flags, AP, ME, AP) + b"\0" * (head - 24) + secret
            self.assertEqual(host("keep", f.hex(), "0"), str(head), (kind, flags))
            self.assertEqual(host("keep", f.hex(), "1"), str(len(f)))
        b = beacon(b"x")
        self.assertEqual(host("keep", b.hex(), "0"), str(len(b)))
        for n in (0, 1, 2, 10):
            self.assertEqual(host("keep", b"\x88\x83".ljust(n, b"\0")[:n].hex(), "0"), str(n))


class TestWifi(unittest.TestCase):
    def setUp(self):
        self.w = sniff.World()

    def security(self, *a, **k):
        self.w.wifi(0, 6, -50, beacon(b"net", *a, **k))
        return self.w.networks[AP]["security"]

    def test_security(self):
        self.assertEqual(self.security(private=False), "open")
        self.assertEqual(self.security(), "WEP")
        self.assertEqual(self.security(b"\xdd\x06\x00\x50\xf2\x01\x01\x00"), "WPA")
        self.assertEqual(self.security(rsn(2)), "WPA2")
        self.assertEqual(self.security(rsn(8)), "WPA3")
        self.assertEqual(self.security(rsn(2, 8)), "WPA2/WPA3")
        self.assertEqual(self.security(rsn(1)), "Enterprise")
        self.assertEqual(self.security(rsn(18), private=False), "Enhanced Open")
        self.assertEqual(self.security(b"\x30\x03\x01\x00\x00"), "WPA2")

    def test_names(self):
        self.w.wifi(0, 6, -50, beacon(b"\0\0\0\0", b"\x03\x01\x09"))
        self.assertEqual(self.w.networks[AP]["ssid"], "")
        self.assertEqual(self.w.networks[AP]["channel"], 9)  # neighbouring channels are heard too: trust the beacon
        self.w.wifi(0, 6, -50, beacon("Café".encode()))
        self.w.wifi(0, 6, -50, beacon(b"\0\0"))  # hidden again: keep the name
        self.assertEqual(self.w.networks[AP]["ssid"], "Café")
        self.w.wifi(0, 6, -50, beacon(b"a\x1b]0;owned\x07\x9b\xc2\x9b"))
        self.assertTrue(self.w.networks[AP]["ssid"].isprintable())

    def test_devices(self):
        self.w.wifi(0, 6, -50, beacon(b"Home"))
        self.w.wifi(0, 6, -60, frame(0x40, 0, ALL, ME, ALL, b"\0\4Cafe\1\0"))
        self.w.wifi(1, 6, -61, frame(0x88, 1, AP, ME, AP))
        self.w.wifi(2, 6, -40, frame(0x88, 2, ME, AP, AP))
        s = self.w.stations[ME]
        self.assertEqual((s["ap"], s["asks"], s["rssi"], s["seen"]), (AP, {"Cafe"}, -61, 2))
        self.w.wifi(2, 6, -40, frame(0x08, 2, b"\x01\0\x5e\0\0\1", AP, AP))  # multicast isn't a device
        self.assertEqual(len(self.w.stations), 1)
        self.assertTrue(any("Home  looks for Cafe" in x for x in self.w.lines(3)))

    def test_garbage(self):
        rnd = random.Random(3)
        for i in range(20000):
            f = bytearray(rnd.randbytes(rnd.randrange(80)))
            if len(f) > 0:
                f[0] = rnd.choice((0x80, 0x40, 0x50, 0x08, 0x88, f[0]))
            self.w.wifi(i, 1, -1, bytes(f))
        self.w.lines(0)


class TestBluetooth(unittest.TestCase):
    ADDR = b"\xc5\1\2\3\4\5"

    def setUp(self):
        self.w = sniff.World()

    def test_advertisement(self):
        self.w.hci(0, report(self.ADDR, b"\2\1\6" b"\5\x09Lamp" b"\5\xff\x75\0\1\2", kind=1, rssi=-77))
        d = self.w.ble[(1, self.ADDR)]
        self.assertEqual((d["name"], d["info"], d["rssi"], d["count"]), ("Lamp", "Samsung", -77, 1))
        self.assertTrue(any("c5:01:02:03:04:05" in x and "static" in x for x in self.w.lines(0)))

    def test_tracker(self):
        self.w.hci(0, report(self.ADDR, b"\x06\xff\x4c\0\x12\x19\x10"))
        self.assertIn("Find My", self.w.ble[(0, self.ADDR)]["info"])

    def test_several_in_one_packet(self):
        self.w.hci(0, report(self.ADDR, b"\2\1\6", count=3))
        self.assertEqual(self.w.ble[(0, self.ADDR)]["count"], 3)

    def test_garbage(self):
        rnd = random.Random(4)
        for i in range(20000):
            self.w.hci(i, b"\x04\x3e\x00\x02" + rnd.randbytes(rnd.randrange(60)))
        self.w.lines(0)


class TestTool(unittest.TestCase):
    def test_channels(self):
        self.assertEqual(sniff.parse_channels("1-13"), 8191)
        self.assertEqual(sniff.parse_channels("1,6,11"), 1 | 32 | 1024)
        for bad in ("0", "14", "5-3", "a", "", "1,,2"):
            with self.assertRaises((ValueError, sniff.argparse.ArgumentTypeError)):
                sniff.parse_channels(bad)

    def test_capture_file_structure(self):
        f = io.BytesIO()
        p = sniff.Pcapng(f)
        p.wifi(1700000000.5, 5, 6, -40, 100, b"abcde")
        p.ble(1700000001, b"\x04\x3e")
        data, kinds = f.getvalue(), []
        while data:
            kind, n = struct.unpack_from("<II", data)
            self.assertEqual((n % 4, data[n - 4:n]), (0, struct.pack("<I", n)))
            kinds.append(kind)
            data = data[n:]
        self.assertEqual(kinds, [0x0A0D0D0A, 1, 1, 6, 6])


if __name__ == "__main__":
    unittest.main()
