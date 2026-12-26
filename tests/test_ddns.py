"""Tests for the fixed-name logic (firmware/main/p2p_ddns_core.c), built for the host as tests/host/p2p_host."""
import subprocess
import unittest
from pathlib import Path
from urllib.parse import parse_qs

HOST = Path(__file__).resolve().parents[1] / "tests" / "host" / "p2p_host"
V4, A, B = "198.51.100.20", "2001:db8:a::50", "2001:db8:b::50"
DAY = 24 * 3600


def run(*args):
    r = subprocess.run([str(HOST), *map(str, args)], capture_output=True, text=True)
    assert r.returncode in (0, 1) and not r.stderr, r.stderr
    return r.stdout.strip() if r.returncode == 0 else None


def steps(*s, rnd=0):
    """(time, ip4, ip6, status) -> [(sent, current, next try)]"""
    out = run("ddns-run", rnd, *(f"{t},{ip4 or '-'},{ip6 or '-'},{status}" for t, ip4, ip6, status in s))
    return [(a == "send", b == "current", int(c)) for a, b, c in (line.split() for line in out.splitlines())]


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestInput(unittest.TestCase):
    def test_host(self):
        for h in ("myhome.dynv6.net", "a.b", "my-home2.v6.rocks", "x" * 59 + ".net"):
            self.assertEqual(run("ddns-host", h), "ok", h)
        for h in ("", "myhome", ".dynv6.net", "myhome.", "my..home.net", "-a.net", "a-.net", "a.net-", "MyHome.dynv6.net", "1.2.3.4",
                  "a.net:51820", "a.net&token=x", "a.net/x", "a b.net", "a.net\n", "a_b.net", "é.net", "x" * 60 + ".net"):
            self.assertIsNone(run("ddns-host", h), h)

    def test_token(self):
        for t in ("abcdEFGH_-12", "x" * 64):
            self.assertEqual(run("ddns-token", t), "ok")
        for t in ("", "short12", "x" * 65, "abcdefgh&ipv4=1.2.3.4", "abcdefgh ijk", "abcdefgh\r\nX: y", "abcdefgh%20"):
            self.assertIsNone(run("ddns-token", t), t)

    def test_query(self):
        def q(ip4, ip6):
            return {k: v[0] for k, v in parse_qs(run("ddns-query", "a.dynv6.net", "tokentoken", ip4, ip6)).items()}
        base = {"hostname": "a.dynv6.net", "token": "tokentoken"}
        self.assertEqual(q("", A), {**base, "ipv4": "-", "ipv6": A})  # phones would prefer a stale IPv4 address
        self.assertEqual(q(V4, A), {**base, "ipv4": V4, "ipv6": A})
        self.assertEqual(q(V4, ""), {**base, "ipv4": V4})
        longest = run("ddns-query", "x" * 59 + ".net", "t" * 64, "255.255.255.255", ":".join(["ffff"] * 8))
        self.assertTrue(longest.endswith("ffff"))


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestSchedule(unittest.TestCase):
    def test_updates_on_change_only(self):
        r = steps((0, "", A, 200), (15, "", A, 200), (3600, "", A, 200), (3615, "", B, 200), (3630, "", B, 200))
        self.assertEqual([x[0] for x in r], [True, False, False, True, False])
        self.assertTrue(all(x[1] for x in r))

    def test_ipv4_appearing_and_disappearing_is_a_change(self):
        self.assertEqual([x[0] for x in steps((0, "", A, 200), (60, V4, A, 200), (120, "", A, 200))], [True] * 3)

    def test_flapping_address_is_limited_to_one_request_a_minute(self):
        r = steps(*((t, "", (A, B)[t // 15 % 2], 200) for t in range(0, 600, 15)))
        self.assertLessEqual(sum(x[0] for x in r), 10)

    def test_never_publishes_nothing(self):
        r = steps((0, "", "", 200), (15, "", A, 200), (600, "", "", 200), (615, "", A, 200))
        self.assertEqual([x[0] for x in r], [False, True, False, False])

    def test_daily_refresh(self):
        self.assertEqual([x[0] for x in steps((0, "", A, 200), (DAY - 1, "", A, 200), (DAY, "", A, 200), (DAY + 60, "", A, 200))],
                         [True, False, True, False])

    def test_backoff_and_recovery(self):
        t, waits = 0, []
        seq = []
        for status in (0, -1, 500, 503, 429, 408, 302, 0, 0):
            seq.append((t, "", A, status))
            nxt = steps(*seq)[-1]
            self.assertTrue(nxt[0])
            self.assertFalse(nxt[1])
            waits.append(nxt[2] - t)
            t = nxt[2]
        self.assertEqual(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600])
        self.assertEqual(steps(*seq, (t, "", A, 200), (t + 60, "", B, 0))[-1][2], t + 120)  # starts again at a minute

    def test_refused_token_waits_an_hour_even_if_the_address_changes(self):
        for status in (400, 401, 403, 404, 422):
            r = steps((0, "", A, status), (60, "", B, 200), (3599, "", B, 200), (3600, "", B, 200))
            self.assertEqual([x[0] for x in r], [True, False, False, True], status)

    def test_retries_are_spread(self):
        nexts = {steps((0, "", A, 0), rnd=rnd)[0][2] for rnd in range(0, 4000000000, 123456789)}
        self.assertGreater(len(nexts), 8)
        self.assertTrue(all(60 <= n <= 75 for n in nexts), nexts)

    def test_failed_change_makes_the_name_stale(self):
        r = steps((0, "", A, 200), (60, "", B, 0), (75, "", A, 0))
        self.assertEqual([x[1] for x in r], [True, False, True])


if __name__ == "__main__":
    unittest.main()
