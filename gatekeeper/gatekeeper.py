#!/usr/bin/env python3
"""Asks for approval on a Gatekeeper board: somebody has to press its button before something risky happens.

  gatekeeper.py setup --ssid MyWifi       set up a new board on USB, once
  gatekeeper.py ask "Deploy to production?"   exit code 0 only if approved; prints a signed receipt
  gatekeeper.py run -- terraform apply    runs the command only if approved
  gatekeeper.py hook                      for Claude Code: asks before risky commands (see hook-config)
  gatekeeper.py hook-config               prints the settings for that
  gatekeeper.py verify receipt.json       checks a receipt, on any computer
"""
import argparse
import getpass
import hashlib
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CONFIG = Path(os.environ.get("GATEKEEPER_CONFIG") or Path.home() / ".config/gatekeeper.json")
MAX_TEXT = 4000  # bytes, as in the firmware
TIMEOUT = 120
# Bash commands that need approval. "rules" in the config file replaces this list. A safety net, not a wall:
# someone who wants to get around it can. What must not happen without approval has to check the receipt.
RULES = [
    r"\bsudo\b", r"\brm\s+(-\S+\s+)*-\w*[rf]", r"\brm\b.*--(recursive|force)", r"\bfind\b.*-(delete|exec)\b", r"\b(dd|mkfs\S*|shred|wipefs)\s",
    r"\bgit\b.*\b(push|clean|filter-branch|filter-repo)\b", r"\bgit\b.*\breset\b.*--hard", r"\bgit\b.*\bbranch\b.*\s-D",
    r"\b(curl|wget)\b.*\|\s*(sudo\s+)?\S*(sh|python\d?|node|perl|ruby)\b", r"\beval\b", r"\bbase64\b.*\s(-d|-D|--decode)\b.*\|",
    r"\bgh\b.*\b(merge|release|delete|secret|api|workflow)\b", r"\b(npm|pnpm|yarn|cargo|twine|gem|poetry|uv)\b.*\b(publish|upload|yank)\b",
    r"\b(terraform|tofu|pulumi)\b.*\b(apply|destroy|up|import)\b", r"\b(kubectl|helm|oc)\b.*\b(apply|create|delete|replace|patch|edit|scale|drain|exec|install|upgrade|uninstall|rollback)\b",
    r"\b(aws|gcloud|gsutil|az|heroku|flyctl|vercel|netlify)\s", r"\bdocker\b.*\b(push|prune|rm|rmi)\b", r"\b(ssh|scp|sftp|rsync)\s",
    r"\b(drop|truncate)\s+(table|database|schema|index)\b", r"\bdelete\s+from\b", r"\bch(mod|own)\s+(-\S+\s+)*-\w*R", r"\b(crontab|systemctl|launchctl)\s",
    r"\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.aws/|\.env\b|gatekeeper\.json|\.claude/settings",
]


class Refused(Exception):
    """Anything but a valid approval."""


def printable(s):
    return "".join(c if c.isprintable() or c == "\n" else f"\\u{{{ord(c):x}}}" for c in s)


def load_config():
    try:
        c = json.loads(CONFIG.read_text())
        return {"token": str(c["token"]), "public_key": str(c["public_key"]), "hosts": [str(h) for h in c["hosts"]], "rules": c.get("rules", RULES)}
    except FileNotFoundError:
        raise Refused(f"no board is set up ({CONFIG} doesn't exist): run gatekeeper.py setup") from None
    except (ValueError, KeyError, TypeError):
        raise Refused(f"{CONFIG} is damaged") from None


# --- receipts ---
def check(receipt, public_key, nonce=None):
    """Raises Refused unless this is an approval signed by the board."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        decision, counter, n, text = receipt["decision"], receipt["counter"], receipt["nonce"], receipt["text"]
        if not (isinstance(counter, int) and re.fullmatch("[0-9a-f]{32}", n) and re.fullmatch("[a-z]+", decision)):
            raise ValueError
        statement = f"gatekeeper 1\n{decision}\n{counter}\n{n}\n{hashlib.sha256(text.encode()).hexdigest()}\n"
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(public_key))
        key.verify(bytes.fromhex(receipt["signature"]), statement.encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Refused("the signature is wrong: this was not decided on your board") from None
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Refused("the receipt is damaged") from None
    if nonce is not None and n != nonce:
        raise Refused("the receipt belongs to another request")
    if decision != "approved":
        raise Refused({"denied": "refused on the board", "expired": "nobody pressed the button in time"}.get(decision, decision))


# --- the board ---
class Board:
    def __init__(self, config):
        self.c, self.host = config, None
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # it's in this network: never use a proxy

    def call(self, path, nonce, body=None, seconds=0):
        headers = {"X-Token": self.c["token"], "X-Nonce": nonce, "X-Timeout": str(seconds), "Content-Type": "text/plain"}
        error = None
        for host in [self.host] if self.host else self.c["hosts"]:
            try:
                with self.http.open(urllib.request.Request(f"http://{host}{path}", body, headers), timeout=5) as r:
                    data = json.loads(r.read(4096))
                self.host = host
                return data if isinstance(data, dict) else {}
            except urllib.error.HTTPError as e:
                if e.code == 409:
                    return {"state": "busy"}
                if e.code == 401:
                    raise Refused("the board doesn't know this computer: was it set up again?") from None
                error = f"HTTP {e.code}"
            except (OSError, ValueError) as e:
                error = str(getattr(e, "reason", e))
        raise ConnectionError(error)


def fit(text):
    """Shortens a long text visibly. The board shows and signs the result, which names the hash of the whole."""
    b = text.encode("utf-8", "replace")
    if len(b) <= MAX_TEXT:
        return b.decode()
    note = f"\n\n[… {len(b)} bytes in total, the middle is left out. SHA-256 of all: {hashlib.sha256(b).hexdigest()} …]\n\n"
    half = (MAX_TEXT - len(note.encode())) // 2
    return b[:half].decode("utf-8", "ignore") + note + b[-half:].decode("utf-8", "ignore")


def ask(text, timeout=TIMEOUT, nonce=None, say=lambda s: None):
    """Returns the signed receipt, or raises Refused."""
    config, nonce = load_config(), nonce or secrets.token_hex(16)
    text = fit(text.replace("\0", "\\0"))
    if not text.strip():
        raise Refused("nothing to ask")
    board, end, told = Board(config), time.monotonic() + timeout, False
    while True:
        left = int(end - time.monotonic())
        if left < 5:
            raise Refused("the board was busy with another request")
        try:
            if board.call("/ask", nonce, text.encode(), min(left, 300)).get("state") == "waiting":
                break
        except ConnectionError as e:
            raise Refused(f"can't reach the board ({e}): is it switched on and on this network?") from None
        if not told:
            say("another request is waiting on the board")
            told = True
        time.sleep(1)
    say("waiting for the button on the board: press = approve, hold for 2 seconds = refuse")
    failures = 0
    while time.monotonic() < end + 10:
        time.sleep(0.5)
        try:
            r = board.call("/result", nonce)
            failures = 0
        except ConnectionError:
            failures += 1
            if failures > 10:
                break
            continue
        if r.get("state") == "waiting":
            continue
        if r.get("state") not in ("approved", "denied", "expired"):
            raise Refused("the board lost the request (did it restart?)")
        receipt = {"text": text, "decision": r["state"], "nonce": nonce, "counter": r.get("counter"), "signature": r.get("signature")}
        check(receipt, config["public_key"], nonce)
        return receipt
    raise Refused("lost the connection to the board")


# --- commands ---
def cmd_ask(args):
    if args.nonce and not re.fullmatch("[0-9a-f]{32}", args.nonce):
        raise Refused("--nonce must be 32 hex digits")
    print(json.dumps(ask(args.text, args.timeout, args.nonce, lambda s: print(s, file=sys.stderr)), ensure_ascii=False))


def cmd_run(args):
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise Refused("no command given")
    ask(f"Run on {socket.gethostname()} in {os.getcwd()}:\n{shlex.join(command)}", args.timeout, say=lambda s: print(s, file=sys.stderr))
    try:
        return subprocess.run(command).returncode
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 127


def cmd_verify(args):
    receipt = json.loads(sys.stdin.read() if args.receipt == "-" else Path(args.receipt).read_text())
    if not isinstance(receipt, dict):
        raise Refused("the receipt is damaged")
    check(receipt, args.public_key or load_config()["public_key"], args.nonce)
    if args.text is not None and receipt["text"] != args.text:
        raise Refused("the receipt approves something else: " + printable(receipt["text"]))
    print(f"approved, number {receipt['counter']}:\n{printable(receipt['text'])}")


def question(call, rules, everything=False):
    """What to ask for this tool call, or None if it needs no approval."""
    tool, given = call["tool_name"], call["tool_input"]
    where = f"Claude Code on {socket.gethostname()} in {call.get('cwd', '?')} wants to "
    if tool == "Bash":
        command = given["command"]
        if everything or any(re.search(r, command, re.I | re.S) for r in rules):
            return where + "run:\n" + command
        return None
    return where + f"use {tool}:\n" + "\n".join(f"{k}: {v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)}" for k, v in given.items())


def cmd_hook(args):
    """Only ever adds a check. Approved calls still go through Claude Code's own permissions; every failure refuses."""
    try:
        call = json.load(sys.stdin)
        text = question(call, load_config()["rules"], args.all)
        if text is not None:
            ask(text, args.timeout)
        return 0
    except Refused as e:
        reason = str(e)
    except KeyboardInterrupt:
        reason = "interrupted"
    except Exception as e:
        reason = f"the check failed ({type(e).__name__}: {e})"
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason":
                      f"Gatekeeper: {reason}. This needs a person's approval. Don't look for a way around it; tell the user."}}))
    return 0


def cmd_hook_config(args):
    command = shlex.join([sys.executable, str(Path(__file__).resolve()), "hook"])
    print(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
        {"type": "command", "command": command, "timeout": TIMEOUT + 60, "onFailure": "block"}]}]}}, indent=2))


def cmd_setup(args):
    import serial
    if args.port is None:
        from serial.tools import list_ports
        ports = [p.device for p in list_ports.comports() if p.vid is not None]
        if len(ports) != 1:
            raise Refused("connect the board by USB, or name its port with --port" + (": " + ", ".join(ports) if ports else ""))
        args.port = ports[0]
    password = os.environ.get("GATEKEEPER_WIFI_PASSWORD")
    if password is None:
        password = getpass.getpass(f"Password of Wi-Fi '{args.ssid}': ")
    if not 1 <= len(args.ssid.encode()) <= 32 or (password and not 8 <= len(password.encode()) <= 63):
        raise Refused("the Wi-Fi name must have 1-32 characters and the password 8-63 (or none)")
    s = serial.serial_for_url(args.port, baudrate=115200, timeout=0.2, write_timeout=1, do_not_open=True)
    try:
        s.dtr = s.rts = False
    except (ValueError, OSError):
        pass
    s.open()

    def write(line):
        try:
            s.write(line.encode() + b"\n")
        except serial.SerialTimeoutException:
            pass  # a built-in USB port that the firmware doesn't read. wait() reports the missing answer

    def wait(words, seconds, send=None):
        end, again = time.time() + seconds, 0
        while time.time() < end:
            if send and time.time() > again:
                write(send)
                again = time.time() + 1
            m = re.match(r"@gk (\w+) ?(.*)", s.readline().decode("ascii", "replace").strip())
            if m and m[1] in words:
                return m[1], m[2].split()
        raise Refused("no answer from the board. Is the Gatekeeper firmware on it, and is no other program using the port?"
                      if send else "the board can't connect. Check the Wi-Fi name and password (2.4 GHz only) and run setup again with --replace")
    write("")
    state, _ = wait(("new", "ready"), 10, "status")
    if state == "ready":
        if not args.replace:
            raise Refused("this board is already set up. --replace gives it a new key; receipts from the old one stop being valid")
        write("reset")
        wait(("wiped",), 10)
        wait(("new",), 20)
    write(f"setup {args.ssid.encode().hex()} {password.encode().hex() or '-'}")
    state, r = wait(("ok", "bad", "failed"), 20)
    if state != "ok" or len(r) != 3:
        raise Refused("the board didn't accept the settings")
    public_key, token, view = r
    print("Connecting the board to the Wi-Fi…")
    ip = wait(("ip",), 60)[1][0]
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG.with_name(CONFIG.name + ".new")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"hosts": ["gatekeeper.local", ip], "token": token, "public_key": public_key}, f, indent=2)
    os.replace(tmp, CONFIG)
    print(f"""Done. Saved to {CONFIG}

1. Open this on your phone and keep it: it shows what you are about to approve.
     http://gatekeeper.local/#{view}     or     http://{ip}/#{view}
2. Unplug the board from this computer and power it from a phone charger. On USB, a program on this
   computer could press the button or read the key.

Public key, for verify on other computers:
{public_key}""")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup")
    p.add_argument("--ssid", required=True, help="name of your 2.4 GHz Wi-Fi")
    p.add_argument("--port", help="serial port (found by itself if there is only one)")
    p.add_argument("--replace", action="store_true", help="wipe a board that is already set up")
    p.set_defaults(fn=cmd_setup)
    timeout = argparse.ArgumentParser(add_help=False)
    timeout.add_argument("--timeout", type=int, default=TIMEOUT, help=f"seconds to wait for the button (default {TIMEOUT})")
    p = sub.add_parser("ask", parents=[timeout])
    p.add_argument("text")
    p.add_argument("--nonce", help="random value from whoever will check the receipt, so it can't be used twice")
    p.set_defaults(fn=cmd_ask)
    p = sub.add_parser("run", parents=[timeout])
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("hook", parents=[timeout])
    p.add_argument("--all", action="store_true", help="ask before every Bash command, not only risky ones")
    p.set_defaults(fn=cmd_hook)
    sub.add_parser("hook-config").set_defaults(fn=cmd_hook_config)
    p = sub.add_parser("verify")
    p.add_argument("receipt", help="file, or - for standard input")
    p.add_argument("--public-key", help="default: the one of your own board")
    p.add_argument("--nonce", help="the value you gave out; without it, an old receipt is accepted too")
    p.add_argument("--text", help="the exact text that must have been approved")
    p.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    try:
        return args.fn(args) or 0
    except Refused as e:
        print(f"not approved: {e}" if args.cmd != "setup" else f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, ImportError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
