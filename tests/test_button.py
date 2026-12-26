"""The BOOT button's meaning (firmware/main/p2p_button.c), built for the host as tests/host/p2p_host."""
import subprocess
import unittest
from pathlib import Path

HOST = Path(__file__).resolve().parent / "host" / "p2p_host"


def press(*presses, end=20000):
    """(start ms, length ms) -> [event]"""
    changes = [c for start, length in presses for c in ((start, 1), (start + length, 0))] + [(end, 0)]
    out = subprocess.run([str(HOST), "button"], input="\n".join(f"{t} {v}" for t, v in changes), capture_output=True, text=True, check=True)
    return [line.split()[1] for line in out.stdout.splitlines()]


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestButton(unittest.TestCase):
    def test_three_short_presses(self):
        for length in (60, 200, 700):
            self.assertEqual(press((1000, length), (1900, length), (2800, length)), ["wifi"], length)
        self.assertEqual(press((1000, 100), (1300, 100), (1600, 100), (1900, 100), (2200, 100), (2500, 100)), ["wifi", "wifi"])

    def test_anything_less_does_nothing(self):
        self.assertEqual(press((1000, 100)), [])
        self.assertEqual(press((1000, 100), (1300, 100)), [])
        self.assertEqual(press((1000, 100), (1300, 100), (9000, 100)), [])      # too slow
        self.assertEqual(press((1000, 100), (1300, 1000), (2500, 100)), [])     # one was long
        self.assertEqual(press((1000, 10), (1100, 10), (1200, 10), (1300, 10)), [])  # contact bounce

    def test_bouncing_contacts_count_once(self):
        self.assertEqual(press((1000, 10), (1020, 200), (1240, 10)), [])
        self.assertEqual(press(*(p for t in (1000, 1500, 2000) for p in ((t, 10), (t + 20, 200), (t + 240, 10)))), ["wifi"])

    def test_holding_resets(self):
        self.assertEqual(press((1000, 1000)), [])
        self.assertEqual(press((1000, 4900)), ["reset-soon"])
        self.assertEqual(press((1000, 9000)), ["reset-soon", "reset"])
        self.assertEqual(press((1000, 100), (1300, 100), (1600, 4900)), ["reset-soon"])  # never Wi-Fi by accident on the way


if __name__ == "__main__":
    unittest.main()
