# Wi-Fi and Bluetooth LE sniffer

Turns a bare ESP32 board (about $5) into a listening device for your computer. It shows the Wi-Fi networks, Wi-Fi
devices and Bluetooth LE devices nearby, and passes the packets to Wireshark.

It only listens: it never sends anything over the air. Use it on your own networks and devices, or where you have
permission. In many countries, recording other people's traffic is illegal.

## Start

With [ESP-IDF 5.3](https://docs.espressif.com/projects/esp-idf/en/v5.3.2/esp32/get-started/) and the board on USB:

```sh
cd sniffer
idf.py set-target esp32 flash      # or esp32s3
pip install -r requirements.txt
python3 sniff.py
```

```
WI-FI NETWORKS (2)
  name                             address           ch  dBm  security       seen
  Home                             00:aa:bb:cc:dd:01  1  -41  WPA2           now
...
BLUETOOTH LE (1)
  address            dBm  address type name                     maker                              seen
  c6:05:04:03:02:01  -55  static       Heart-1                                                     now
```

| Command | What it does |
|---|---|
| `sniff.py --wireshark` | shows the packets in Wireshark as they arrive |
| `sniff.py -w capture.pcapng` | saves them |
| `sniff.py --wifi --channels 6` | stays on one channel, so it misses less |
| `sniff.py --ble` | only Bluetooth |
| `sniff.py --full` | also keeps the contents of data packets |

Without `--full`, the board drops the contents of data packets and keeps only who sends to whom. With it, you can use
Wireshark to decrypt your own WPA2 network, if you know its password and capture a device joining.

## Good uses

- See which devices are around, and which networks your phone or laptop asks for by name.
- Find a weak or unprotected network of yours, or a channel that is less busy.
- Notice an unknown tracker: AirTags and similar are labelled "Apple Find My". Your own ones are listed too.
- Learn how Wi-Fi and Bluetooth work, or debug your own device.

## Limits

- 2.4 GHz only, like the chip. It doesn't hear 5 or 6 GHz Wi-Fi.
- It hears one channel at a time, and Wi-Fi and Bluetooth share one radio and take turns. So it always misses something.
- Bluetooth LE advertisements only. It can't follow connections, and Bluetooth Classic devices (many headphones) don't show.
- Phones change their addresses, so one phone can show up as several devices.
- If "lost" appears at the bottom, more arrived than the serial port can carry. Use fewer channels or leave out `--full`.

## Tests

```sh
make -C tests/host && python3 tests/test_core.py     # protocol, file format, packet parsing
python3 tests/test_emulator.py                       # firmware in QEMU with sniff.py; see its docstring
```

QEMU has no radio, so the emulator build makes up its traffic. `main/radio.c`, which drives the real radio, can only
be tested on a board.
