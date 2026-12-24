"""Tests for the IPv6 endpoint parser and firewall (firmware/main/p2p_ip6.c), built for the host as tests/host/p2p_host."""
import ipaddress
import struct
import subprocess
import unittest
from pathlib import Path

HOST = Path(__file__).resolve().parents[1] / "tests" / "host" / "p2p_host"
WG = 51820
SYN, ACK, RST = 2, 16, 4


def run(*args):
    r = subprocess.run([str(HOST), *args], capture_output=True, text=True)
    assert r.returncode in (0, 1) and not r.stderr, r.stderr
    return r.stdout.strip() if r.returncode == 0 else None


def packet(proto, l4, src="2001:db8:1::9"):
    return struct.pack("!IHBB", 6 << 28, len(l4), proto, 64) + ipaddress.ip_address(src).packed + ipaddress.ip_address("2001:db8::50").packed + l4


def tcp(flags, dport=80):
    return struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 5 << 4, flags, 1024, 0, 0)


def udp(dport, sport=40000):
    return struct.pack("!HHHH", sport, dport, 8, 0)


def allowed(pkt):
    return run("ip6-allowed", pkt.hex()) == "allow"


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestEndpoint(unittest.TestCase):
    def test_valid(self):
        for ip in ("2001:db8::1", "2001:DB8:0:0:1::", "2405:201:0:b12c:540e:4f2d:2c80:ae4b", "3fff::", "2000::ffff:1"):
            self.assertEqual(run("ep6", f"[{ip}]:51821"), f"{ipaddress.ip_address(ip).packed.hex()} 51821", ip)
        self.assertTrue(run("ep6", "[2001:db8::1]:65535").endswith(" 65535"))

    def test_invalid(self):
        for ip in ("", ":", "::", "::1", "fe80::1", "fd00::1", "ff02::1", "::ffff:1.2.3.4", "2001:db8", "2001:db8:::1", "2001::db8::1",
                   "2001:db8::12345", "2001:db8::g", "2001:db8::1:", "1:2:3:4:5:6:7:8:9", "2001:2:3:4:5:6:7:8:9", "2001:2:3:4:5:6:7:8::",
                   "2001:db8::1%1", "1.2.3.4"):
            self.assertIsNone(run("ep6", f"[{ip}]:51821"), ip)
        for ep in ("2001:db8::1:51821", "[2001:db8::1]", "[2001:db8::1]:", "[2001:db8::1]:0", "[2001:db8::1]:65536", "[2001:db8::1]:-1",
                   "[2001:db8::1]: 1", "[2001:db8::1]:1x", "[2001:db8::1]:99999999999", "[2001:db8::1", "", "1.2.3.4:5"):
            self.assertIsNone(run("ep6", ep), ep)


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestFirewall(unittest.TestCase):
    def test_only_wireguard_accepts_udp(self):
        self.assertTrue(allowed(packet(17, udp(WG))))
        for port in (53, 67, 123, 1900, 5353, 80, WG + 1):
            self.assertFalse(allowed(packet(17, udp(port))), port)
        self.assertFalse(allowed(packet(17, udp(5353, sport=WG))))

    def test_no_incoming_tcp_connections(self):
        for src in ("2001:db8:1::9", "fe80::1"):
            self.assertFalse(allowed(packet(6, tcp(SYN), src)))
            self.assertFalse(allowed(packet(6, tcp(SYN | 0xC0), src)))  # with ECN flags
        for flags in (SYN | ACK, ACK, RST, ACK | 1):  # answers to the device's own connections
            self.assertTrue(allowed(packet(6, tcp(flags))), flags)

    def test_address_configuration_works(self):
        self.assertTrue(allowed(packet(58, bytes([134]) + bytes(15), "fe80::1")))                      # router advertisement
        self.assertTrue(allowed(packet(0, bytes([58, 0, 5, 2, 0, 0, 1, 0, 130]) + bytes(23), "fe80::1")))  # multicast query

    def test_nothing_hides_behind_extension_headers(self):
        for proto in (0, 43, 44, 60, 50, 51, 4, 41, 59, 132):
            self.assertFalse(allowed(packet(proto, bytes([6, 0, 0, 0, 0, 0, 0, 0]) + tcp(SYN))), proto)

    def test_truncated(self):
        for full in (packet(6, tcp(SYN)), packet(17, udp(80)), packet(0, bytes([6]) + bytes(7))):
            for n in range(len(full)):
                self.assertFalse(allowed(full[:n]), n)
        for n in range(40 + 20):
            self.assertFalse(allowed(packet(6, tcp(ACK))[:n]), n)
        self.assertFalse(allowed(b"\x45" + bytes(60)))


if __name__ == "__main__":
    unittest.main()
