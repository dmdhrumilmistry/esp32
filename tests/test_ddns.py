"""Tests for the fixed-name logic (firmware/main/p2p_ddns_core.c), built for the host as tests/host/p2p_host."""
import html
import re
import subprocess
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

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


def presets():
    """The services offered by the admin page: {name: (url, user)}"""
    page = (HOST.parents[2] / "firmware/main/www/index.html").read_text(encoding="utf-8")
    return {m[1]: (m[2], m[3]) for m in re.finditer(r'\{name: "([^"]+)", url: "([^"]+)", user: "(\w*)"', page)}


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestSettings(unittest.TestCase):
    URL = "https://dns.example/nic/update?hostname={host}&myip={ips}"

    def check(self, host="myhome.example.org", user="me", secret="secret", url=URL):
        r = subprocess.run([str(HOST), "ddns-check", host, user, secret, url], capture_output=True, text=True)
        self.assertEqual(r.stderr, "")
        return r.stdout.strip()

    def request(self, url, ip4, ip6, host="myhome.example.org", secret="secret"):
        return run("ddns-request", host, "me", secret, url, ip4, ip6)

    def test_host(self):
        for h in ("myhome.dynv6.net", "a.b", "my-home2.v6.rocks", "x" * 59 + ".net"):
            self.assertEqual(self.check(host=h), "ok", h)
        for h in ("", "myhome", ".dynv6.net", "myhome.", "my..home.net", "-a.net", "a-.net", "a.net-", "MyHome.dynv6.net", "1.2.3.4",
                  "a.net:51820", "a.net&token=x", "a.net/x", "a b.net", "a.net\n", "a_b.net", "é.net"):
            self.assertIn("name must", self.check(host=h), h)

    def test_user_and_secret(self):
        for secret in ("x", "p&ss w%rd#=?/:", "x" * 128):
            self.assertEqual(self.check(secret=secret), "ok")
        for kw in ({"secret": ""}, {"secret": "a\r\nX: y"}, {"user": "a:b"}, {"user": "a\nb"}, {"user": ""}):
            self.assertNotEqual(self.check(**kw), "ok", kw)
        self.assertEqual(self.check(user="", url="https://dns.example/u?h={host}&t={token}&ip={ipv6}"), "ok")

    def test_url(self):
        for u in ("https://dns.example:8443/u?ip={ipv4|-}", "https://dns.example/{host}/{ipv6}", self.URL):
            self.assertEqual(self.check(url=u), "ok", u)
        for u in ("", "http://dns.example/u?ip={ips}", "https://dns.example?ip={ips}", "https:///u?ip={ips}", "https://{token}.example/u?ip={ips}",
                  "https://dns.example@evil.example/u?ip={ips}", "https://me:pw@dns.example/u?ip={ips}", "https://dns.example:/u?ip={ips}",
                  "https://dns.example:123456/u?ip={ips}", "https://dns.example/u?h={host}", "https://dns.example/u?ip={ips}&x={wifi}",
                  "https://dns.example/u?ip={ips", "https://dns.example/u?ip={ips}}", "https://dns.example/u?ip={ipv4|a&b}",
                  "https://dns.example/u?ip={ips}&h={host|x}", "https://dns.example/u?ip={ips} HTTP/1.1", "https://dns.example/u?ip={ips}\r\nX: y",
                  "https://dns.example/u?ip={ips}#x", "HTTPS://dns.example/u?ip={ips}", "https://192.168.1.1/u?ip={ips}", "https://nas/u?ip={ips}"):
            self.assertNotEqual(self.check(url=u), "ok", u)

    def test_addresses(self):
        url = "https://d.example/u?a={ipv4}&b={ipv6}&c=1"
        self.assertEqual(self.request(url, V4, A), f"https://d.example/u?a={V4}&b={A}&c=1")
        self.assertEqual(self.request(url, "", A), f"https://d.example/u?b={A}&c=1")
        self.assertEqual(self.request(url, V4, ""), f"https://d.example/u?a={V4}&c=1")
        self.assertEqual(self.request("https://d.example/u?c=1&a={ipv4}", "", A), "https://d.example/u?c=1")
        self.assertEqual(self.request("https://d.example/u?a={ipv4}", "", A), "https://d.example/u")
        self.assertEqual(self.request("https://d.example/u?a={ipv4|-}&b={ipv6|}", "", ""), "https://d.example/u?a=-&b=")
        self.assertEqual(self.request("https://d.example/u?i={ips}", V4, A), f"https://d.example/u?i={V4},{A}")
        self.assertEqual(self.request("https://d.example/u?i={ips}", "", A), f"https://d.example/u?i={A}")

    def test_secret_cannot_change_the_request(self):
        secret = "a&ip=1.2.3.4#?/ %{host}\"é"
        out = self.request("https://d.example/u?t={token}&ip={ipv6}", "", A, secret=secret)
        self.assertEqual(parse_qs(urlsplit(out).query), {"t": [secret], "ip": [A]})

    def test_longest_fits_or_is_refused(self):
        longest = ":".join(["ffff"] * 8)
        url = "https://d.example/" + "x" * 130 + "?t={token}&h={host}&i={ips}"
        self.assertTrue(self.request(url, "255.255.255.255", longest, host="x" * 59 + ".net", secret="%" * 128).endswith("ffff"))
        self.assertIsNone(self.request("https://d.example/?" + "t={token}&" * 15 + "i={ips}", V4, A, secret="%" * 128))

    def test_offered_services(self):
        all_, host = presets(), "myhome.example.org"
        self.assertEqual(len(all_), 6)
        for name, (url, user) in all_.items():
            url = url.replace("SERVER", "dns.example")
            self.assertEqual(self.check(url=url, user="me" if user else ""), "ok", name)
            for ip4, ip6 in ((V4, A), ("", A), (V4, "")):
                q = parse_qs(urlsplit(self.request(url, ip4, ip6)).query, keep_blank_values=True)
                self.assertTrue(set(filter(None, (ip4, ip6))) <= set(",".join(sum(q.values(), [])).split(",")), (name, q))
                self.assertIn(host.split(".")[0], str(q), name)
        q = parse_qs(urlsplit(self.request(all_["dynv6"][0], "", A)).query)
        self.assertEqual((q["ipv4"], q["ipv6"]), (["-"], [A]))   # removes an old IPv4 address
        q = parse_qs(urlsplit(self.request(all_["deSEC (dedyn.io)"][0], "", A)).query, keep_blank_values=True)
        self.assertEqual((q["myipv4"], q["myipv6"]), ([""], [A]))  # the same
        self.assertEqual(parse_qs(urlsplit(self.request(all_["DuckDNS"][0], "", A)).query)["domains"], ["myhome"])

    def test_urls_in_the_guide(self):
        guide = (HOST.parents[2] / "web/docs/index.html").read_text(encoding="utf-8")
        urls = [html.unescape(u).replace("SERVER", "dns.example") for u in re.findall(r'<code class="url">([^<]+)</code>', guide)]
        self.assertGreater(len(urls), 3)
        for url in urls:
            self.assertEqual(self.check(url=url, user="" if "{token}" in url else "me"), "ok", url)
            self.assertIn(A, self.request(url, "", A), url)

    def test_replies(self):
        for want, cases in {
            "ok": [(200, f"good {A}"), (200, "nochg"), (200, "OK"), (200, "addresses updated"), (204, ""), (200, "<html>")],
            "refused": [(200, "badauth"), (200, "nohost"), (200, "abuse"), (200, "!donator"), (200, "KO"), (200, "good 127.0.0.1"),
                        (401, ""), (404, "x"), (301, ""), (302, "good")],
            "later": [(200, "911"), (200, "dnserr"), (500, ""), (503, "good"), (429, "")],
            "no-answer": [(0, ""), (-1, "good")]}.items():
            for status, reply in cases:
                self.assertEqual(run("ddns-result", status, reply), want, (status, reply))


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

    def test_unchanged_addresses_are_not_repeated(self):
        """Services block clients that send updates without a change, but drop names that aren't used for a month."""
        self.assertEqual([x[0] for x in steps((0, "", A, 200), (DAY, "", A, 200), (25 * DAY - 1, "", A, 200), (25 * DAY, "", A, 200))],
                         [True, False, False, True])

    def test_backoff_and_recovery(self):
        t, waits, seq = 0, [], []
        for _ in range(8):
            seq.append((t, "", A, 0))
            sent, current, nxt = steps(*seq)[-1]
            self.assertEqual((sent, current), (True, False))
            waits.append(nxt - t)
            t = nxt
        self.assertEqual(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600])
        self.assertEqual(steps(*seq, (t, "", A, 200), (t + 60, "", B, 0))[-1][2], t + 120)  # starts again at a minute

    def test_waits_as_the_protocol_asks(self):
        for status, wait in ((500, 1800), (429, 1800), (401, DAY), (404, DAY)):
            r = steps((0, "", A, status), (wait - 1, "", B, 200), (wait, "", B, 200))  # even if the address changes
            self.assertEqual([x[0] for x in r], [True, False, True], status)

    def test_retries_are_spread(self):
        nexts = {steps((0, "", A, 0), rnd=rnd)[0][2] for rnd in range(0, 4000000000, 123456789)}
        self.assertGreater(len(nexts), 8)
        self.assertTrue(all(60 <= n <= 75 for n in nexts), nexts)

    def test_failed_change_makes_the_name_stale(self):
        r = steps((0, "", A, 200), (60, "", B, 0), (75, "", A, 0))
        self.assertEqual([x[1] for x in r], [True, False, True])


if __name__ == "__main__":
    unittest.main()
