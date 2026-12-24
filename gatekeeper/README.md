# Gatekeeper: a real button between an AI agent and your systems

AI agents run commands by themselves. Gatekeeper makes sure a person agrees to the risky ones: the agent has to wait
until somebody presses a button on an ESP32 board. Your phone shows exactly what you are approving.

```
AI agent wants:  git push origin main
                      │  asks
                 ┌────▼─────┐        ┌───────────────┐
                 │  ESP32   │───────►│  your phone   │  shows the exact command
                 │ [button] │        └───────────────┘
                 └────┬─────┘
                      │  signed "approved" or "denied"
                 runs only if approved
```

- **Short press:** approve. **Hold for 2 seconds:** refuse. **No answer:** refused.
- The board signs each decision with a key that stays on the board. The computer, or a server, checks the signature, so
  nobody in the network can fake an approval.
- If anything goes wrong (board off, Wi-Fi down, damaged settings), the answer is no.

You need any ESP32 board with a BOOT button, and a phone charger. No other parts.

## Set up

With [ESP-IDF 5.3](https://docs.espressif.com/projects/esp-idf/en/v5.3.2/esp32/get-started/) and the board on USB:

```sh
cd gatekeeper
idf.py set-target esp32 flash      # or esp32s3
pip install -r requirements.txt
python3 gatekeeper.py setup --ssid "My Wi-Fi"
```

This prints a link for your phone. Then **unplug the board and power it from a charger**. This matters: on USB, a
program on the computer could press the BOOT button through the serial port, or read the key out of the board.

Try it:

```sh
python3 gatekeeper.py run -- echo "it works"
```

## Use it with Claude Code

```sh
python3 gatekeeper.py hook-config
```

Put what it prints into `~/.claude/settings.json` (or the project's `.claude/settings.json`). From then on, risky Bash
commands wait for the button: `git push`, `rm -rf`, `sudo`, `terraform apply`, `kubectl delete`, `npm publish` and more.
Everything else runs as before.

- To choose the commands yourself, add `"rules": ["regular expression", …]` to `~/.config/gatekeeper.json`.
- To be asked for every Bash command, add `--all` after `hook` in the settings.
- To protect other tools, add them to `"matcher"`, for example `"Bash|mcp__mail__.*"`. They are asked every time.

If a command is longer than 4000 bytes, the phone shows its start and end and says that the middle is left out. Refuse
what you can't read.

The hook only adds a check. An approved command still goes through Claude Code's own permissions.

## Use it in your own scripts and servers

`run -- <command>` runs a command after approval. `ask "<text>"` prints a receipt, and its exit code is 0 only if approved.

For real protection, let the place that does the dangerous thing check the receipt. A deployment server, for example:

```sh
nonce=$(openssl rand -hex 16)                                  # 1. the server makes up a number
gatekeeper.py ask "Deploy v2 to production" --nonce $nonce     # 2. the agent gets the approval
gatekeeper.py verify receipt.json --public-key 04… \
    --nonce $nonce --text "Deploy v2 to production"            # 3. the server checks it, then deploys
```

The agent can't get around this, whatever it does on its own computer. Always check the nonce and the text: without
them, an old receipt, or one for something else, is accepted too.

## What it protects against, and what it doesn't

| | |
|---|---|
| An agent does something risky by mistake | Yes, if a rule matches or a server checks the receipt |
| Somebody fakes the board's answer | Yes, the signature doesn't match |
| Something else is approved than what you see | Yes, if you read the phone: the board signs exactly the text it shows, and hidden characters are made visible |
| An agent works around the hook on purpose | **No.** Rules can be dodged, and an agent that can edit your settings can remove the hook. Use receipts checked by a server |
| Somebody with the board in their hands | **No,** unless you turn on flash encryption and secure boot (see `sdkconfig.defaults`) |
| Somebody in your network reads along | **No.** Requests travel unencrypted inside your network, so a command with a password in it can be seen there |
| Somebody in your network annoys you | **No.** They can block the board or, if they read the token, send requests. They can't approve anything |

## Tests

```sh
make -C tests/host && python3 tests/test_core.py     # button logic, receipts, rules
python3 tests/test_emulator.py                       # firmware in QEMU; see its docstring
```

QEMU has no Wi-Fi radio and no button, so those need a real board.
