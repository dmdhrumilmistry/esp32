# Changing the Wi-Fi without a login

## Problem

The admin page is reachable only through the Wi-Fi that the device has joined. After a new router or Wi-Fi password the
device is offline, and the only way back was a factory reset, which also erases the keys and all clients.

## Goals

* Change the Wi-Fi settings without the admin password and without losing anything else.
* Nothing that someone on the network, or within radio range, can start or use.
* A typing mistake must never leave the device offline.

## Approaches

| | Trade-off |
|---|---|
| **Button on the device, then its own Wi-Fi, chosen** | Shows that the person is at the device. Works with any phone. Needs the recovery code. |
| Setup Wi-Fi opens by itself when the network is lost | No button needed, but anyone nearby can trigger it by jamming the Wi-Fi, and a router restart would too. |
| WPS button | Little typing, but many routers have it disabled, WPA3 doesn't support it, and it needs the router's button. |
| New settings over USB serial | Needs a computer and a program. |

## Design

1. Three short presses of BOOT within 3 seconds save a one-time flag and restart the device. (Holding it for 5 s is
   still the factory reset.)
2. The device opens `p2ptun-setup-xxxx` (WPA2) for 10 minutes instead of joining its network. The flag is already
   cleared, so any restart returns to normal.
3. The page at `http://192.168.4.1/` has two fields: network and password. Every other request gets 403.
4. The new settings are saved **next to** the old ones, and the device restarts and tries them for 60 seconds. If it
   joins, they replace the old ones. If not, the old ones stay and the recovery page opens again with a message.

The admin page uses the same steps 3 and 4 under *Settings → Wi-Fi*, and after a failure returns to the old network.

**Recovery code.** The password of that Wi-Fi is random (12 characters, about 59 bits), made once per device and kept
until a factory reset, so that it can be written down. It is printed on the serial port when the Wi-Fi opens, and shown
to a logged-in admin on request. It isn't part of the regular status that the page polls.

## Security

* Needs the button **and** the code. Neither the network nor a radio can start it.
* The recovery page shows no keys, clients, passwords or addresses, only the name of the current network.
* Someone at the device who also reads its serial port can move it to another Wi-Fi. The admin page still needs its
  password there, and WireGuard its keys. Such a person could also read the flash, unless flash encryption is enabled.
* The tunnel doesn't run during recovery.
