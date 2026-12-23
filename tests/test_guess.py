"""Password guessing limits (firmware/main/p2p_guess.c), built for the host as tests/host/p2p_host."""
import subprocess
import unittest
from pathlib import Path

HOST = Path(__file__).resolve().parent / "host" / "p2p_host"


def lines(cmd, ops):
    text = "\n".join(" ".join(map(str, o)) for o in ops) + "\n"
    return subprocess.run([str(HOST), cmd], input=text, capture_output=True, text=True, check=True).stdout.splitlines()


@unittest.skipUnless(HOST.exists(), "run `make -C tests/host` first")
class TestGuess(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
