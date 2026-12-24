"""End to end: boots the firmware in QEMU and runs sniff.py against it. Wireshark's parser checks the capture files.

Build first:
    idf.py -B build-emulator -D SDKCONFIG=build-emulator/sdkconfig \\
        -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.emulator" build
Needs `pip install -r requirements.txt "esptool<5"`, qemu-system-xtensa (idf_tools.py install qemu-xtensa) and tshark.
QEMU has no radio: main/radio_emulator.c makes up the traffic, so main/radio.c isn't covered.
"""
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build-emulator"
QEMU, TSHARK = shutil.which("qemu-system-xtensa"), shutil.which("tshark")


@unittest.skipUnless(QEMU and TSHARK and (BUILD / "sniffer.bin").exists(), "emulator build, QEMU or tshark missing")
class TestEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = Path(tmp.name)
        flash = cls.dir / "flash.bin"
        subprocess.run([sys.executable, "-m", "esptool", "--chip", "esp32", "merge_bin", "--fill-flash-size", "4MB",
                        "-o", str(flash), "@flash_args"], cwd=BUILD, check=True, capture_output=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.qemu = subprocess.Popen([QEMU, "-machine", "esp32", "-display", "none", "-monitor", "none", "-nic", "none",
                                     "-serial", f"tcp:127.0.0.1:{cls.port},server=on,wait=off", "-drive", f"file={flash},if=mtd,format=raw",
                                     "-global", "driver=timer.esp32.timg,property=wdt_disable,value=true"])
        cls.addClassCleanup(cls.qemu.wait)
        cls.addClassCleanup(cls.qemu.kill)
        time.sleep(3)

    def sniff(self, *args, seconds=6):
        out = self.dir / "c.pcapng"
        r = subprocess.run([sys.executable, str(ROOT / "sniff.py"), "--port", f"socket://127.0.0.1:{self.port}", "--seconds", str(seconds),
                            "-w", str(out), *args], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""), r.stdout)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        return r.stdout, out

    def packets(self, path, *fields):
        """Rows as Wireshark sees them."""
        r = subprocess.run([TSHARK, "-r", str(path), "-T", "fields", *sum((["-e", f] for f in ("_ws.malformed", *fields)), [])],
                           capture_output=True, text=True, check=True)
        rows = [line.split("\t") for line in r.stdout.splitlines()]
        self.assertFalse([x for x in rows if x[0]], "Wireshark finds malformed packets")
        return [x[1:] for x in rows]

    def test_1_everything(self):
        out, path = self.sniff("--channels", "1,6", seconds=7)
        for text in ("Net-1 ", "Net-6 ", "WPA2", "looks for Cafe", "Heart-1", "c6:05:04:03:02:01", "static"):
            self.assertIn(text, out)
        self.assertNotIn("lost", out)
        rows = self.packets(path, "frame.time_epoch", "radiotap.channel.freq", "radiotap.dbm_antsignal", "wlan.fc.type_subtype",
                            "wlan.ssid", "bthci_evt.le_advts_event_type", "btcommon.eir_ad.entry.device_name", "bthci_evt.rssi")
        wifi, ble = [r for r in rows if r[1]], [r for r in rows if not r[1]]
        self.assertEqual({(r[1], r[2]) for r in wifi if r[3] in ("8", "0x0008")}, {("2412", "-41"), ("2437", "-46")})
        self.assertEqual({(r[6], r[7]) for r in ble}, {("Heart-1", "-55")})
        times = [float(r[0]) for r in rows]
        self.assertEqual(times, sorted(times))
        self.assertLess(abs(times[-1] - time.time()), 15)
        # They take turns: never mixed, both get theirs.
        order = [bool(r[1]) for r in rows]
        self.assertLess(sum(a != b for a, b in zip(order, order[1:])), 10)
        self.assertGreater(min(len(wifi), len(ble)), 20)
        self.assertNotIn(b"PRIVATE PAYLOAD", path.read_bytes())

    def test_2_full_and_one_radio(self):
        out, path = self.sniff("--wifi", "--channels", "11", "--full", seconds=4)
        self.assertIn(b"PRIVATE PAYLOAD", path.read_bytes())
        self.assertEqual({r[0] for r in self.packets(path, "radiotap.channel.freq")}, {"2462"})
        out, path = self.sniff("--ble", seconds=4)
        self.assertEqual({r[0] for r in self.packets(path, "radiotap.channel.freq")}, {""})
        self.assertIn("WI-FI NETWORKS (0)", out)

    def test_3_losses_are_reported(self):
        out, path = self.sniff("--wifi", "--channels", "13", "--full", seconds=5)
        lost = re.search(r"(\d+) lost", out)
        self.assertTrue(lost and int(lost[1]) > 100, out[-300:])
        self.assertGreater(len(self.packets(path, "frame.number")), 100)  # and it keeps working
        self.assertIn("Heart-1", self.sniff("--ble", seconds=3)[0])

    def test_4_wrong_port(self):
        r = subprocess.run([sys.executable, str(ROOT / "sniff.py"), "--port", "/dev/does-not-exist"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertTrue(r.stderr.startswith("error: ") and "Traceback" not in r.stderr, r.stderr)


if __name__ == "__main__":
    unittest.main(failfast=True)
