# Local changes to the vendored esp_wireguard

Upstream: https://github.com/trombik/esp_wireguard @ `9217c5be0836e908005301ad2c2d42009e560c0e` (BSD-3-Clause).

1. Dropped `src/esp_wireguard.c` / `include/esp_wireguard.h` (single-peer wrapper). p2ptun uses the
   multi-peer `wireguardif_*` API directly, so `src/` is now the public include dir.
2. `wireguardif.c` / `wireguardif.h`, marked `p2ptun patch`:
   - `wireguardif_set_raw_rx_hook()`: the app sees each datagram on the WireGuard port first and can
     consume it. p2ptun uses this to receive STUN responses on the **same** UDP socket as WireGuard,
     so the public `ip:port` that STUN reports is the NAT mapping WireGuard actually uses (required for
     hole punching).
   - `wireguardif_send_raw()`: send a datagram (a STUN request) from the WireGuard socket.
   - `wireguardif_get_peer_stats()`: per-peer endpoint, last rx/tx and session state for the web UI.
3. **Bug fix, cryptokey routing on receive:** upstream compared the decrypted packet's *destination*
   with the sending peer's allowed IPs. WireGuard requires the *source* to be checked. Upstream
   only worked because its client mode allows `0.0.0.0/0`. With per-peer `/32` allowed IPs
   (server mode), every packet to the LAN was dropped and peers could spoof source addresses. It now
   checks `iphdr->src`.
4. `wireguardif_set_rx_filter()`: hook called for every decrypted packet that passed the source
   check, before `ip_input()`. p2ptun uses it for per-peer access rules (ACLs).
5. Per-peer traffic counters (`rx_bytes` / `tx_bytes` on `struct wireguard_peer`), exposed through
   `wireguardif_get_peer_stats()` for the web UI.
6. **Bug fix, replay protection:** upstream checked for replays only after a packet had already moved the
   peer's endpoint, never for keepalives, and against the wrong keypair for the first packet of a session.
   Someone who recorded a packet could send it again and redirect the peer's tunnel traffic to themselves.
   The check now comes right after decryption (tested in `tests/test_emulator.py`).
7. **Bug fix, expiry:** the previous and next keypairs now expire after `REJECT_AFTER_TIME` too. Before, a
   peer that had left could be reported as up forever.
8. **Bug fixes in `wireguard.c`:** the initiation rate limit compared its timestamps the wrong way round, so
   it never limited anything; the search for an unused session index only considered the last peer.
9. **Bug fix, giving up:** after `wireguardif_connect()`, upstream sent a handshake every 5 s forever if the peer
   had left. It now stops after 90 s without an answer (`REKEY_ATTEMPT_TIME`, as in standard WireGuard), and
   starts again when the peer connects or `wireguardif_connect()` is called again.
10. The UDP socket accepts IPv4 **and** IPv6 (upstream: IPv4 only), so that peers can connect over IPv6 when
    the device's IPv4 is behind carrier-grade NAT. Inside the tunnel it's still IPv4 only.

lwIP's `netif->state` holds this component's data, so ESP-IDF must keep its own pointer elsewhere. That
needs `CONFIG_LWIP_PPP_SUPPORT=y` (or a network bridge), otherwise `netif_add()` crashes.
