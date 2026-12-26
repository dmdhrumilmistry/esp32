# Staying reachable when addresses change

## Problem

A WireGuard config names one endpoint. Home providers change the public address (IPv4, or the IPv6 prefix), and
every config that contains the old address then stops working until it is replaced by hand. Phones also change
their own address all the time, which the home router's IPv6 firewall may not accept.

## Goals

* Import a config once and keep it, if the owner sets up a name.
* Without any account, keep today's behaviour but make it one button, and only ask for an import when one is needed.
* No server of our own, no relay for traffic, no new incoming port.

Not goals: a phone app, relaying traffic, several name providers.

## Approaches

| | Trade-off |
|---|---|
| **Fixed name (dynamic DNS), chosen** | Works with the stock WireGuard apps. Needs a free account, and the name reveals the home address. |
| **Simpler no-account flow, chosen as the default** | Nothing to sign up for, but an address change needs a new import. |
| Own phone app | Could follow every change by itself. Two app stores and a VPN client to maintain. |

## Design

**One source of truth.** `p2p_ddns` publishes exactly what clients can reach, from the same functions that answer
knocks: the IPv4 address only if a router mapping or a manual forward exists, and the public IPv6 address. Without
such an IPv4 path the name's IPv4 address is removed, because the WireGuard apps prefer IPv4 whenever a name has
one. After a prefix change lwIP keeps the old address for a while, so the device uses the address its router
announced last (the longest remaining preferred lifetime).

**Name in the ack.** The device adds `name` (`host:port`) to its ack only while the published addresses match the
current ones. The browser client then writes the name into the config instead of the address. Older clients ignore it.

**One button.** *Connect* knocks (which opens the router's firewall for this phone), and compares the config with the
last one saved. If it's the same, there is nothing to import. If the difference is temporary (the name is being
updated, or this network has no IPv6), it says to keep the tunnel. The WireGuard apps look a name up only when the
tunnel starts, so the page says to turn it off and on.

**Router firewall.** The device sends a small STUN packet over IPv6 from the WireGuard port every 20 s. Routers that
filter by local port only (RFC 6092, endpoint-independent) then stay open without a knock. For the others, the
knock remains.

## Security

* The token goes only to `https://dynv6.com`: a fixed URL, a verified certificate, no redirects. It is never logged
  or sent back to the browser, and a factory reset erases it.
* Host name and token are limited to characters that can't change the request.
* A forged or wrong DNS answer can only stop the connection. WireGuard still authenticates the device by its key.
* The client checks `name` as strictly as other endpoints before it writes a config.
* The name is public: anyone who knows it can look up the home address. The admin page says so.

## Scale

* The device updates on change, and otherwise once a day. At most one request a minute.
* Failures back off from 1 minute to 1 hour, with random spread, so many devices don't retry together after an outage.
  A refused token is retried hourly.
* The name service sees one small request per change, and no traffic. There is nothing central to size or run.
* The update task exists only on devices that use a name.

## Structure

| File | Job |
|---|---|
| `p2p_ddns_core.{c,h}` | Validation, request text, when to update. Portable, host-tested. |
| `p2p_ddns.{c,h}` | Task, HTTPS, status. |
| `p2p_tunnel.c` | Address choice, IPv6 keepalive. |
| `p2p_signal.c`, `p2p_web.c`, `p2p_config.c` | `name` in the ack, settings API, storage. |
| `web/p2ptun-proto.js`, `web/app.js` | Use of `name`, the *Connect* flow. |
