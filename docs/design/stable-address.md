# Staying reachable when addresses change

## Problem

A WireGuard config names one endpoint. Home providers change the public address (IPv4, or the IPv6 prefix), and
every config that contains the old address then stops working until it is replaced by hand. Phones also change
their own address all the time, which the home router's IPv6 firewall may not accept.

## Goals

* Import a config once and keep it, if the owner sets up a name.
* Without any account, keep today's behaviour but make it one button, and only ask for an import when one is needed.
* No server of our own, no relay for traffic, no new incoming port.
* No tie to one name service: changing it is a setting, not a firmware update.

Not goals: a phone app, relaying traffic.

## Approaches

| | Trade-off |
|---|---|
| **Fixed name (dynamic DNS), chosen** | Works with the stock WireGuard apps. Needs a free account, and the name reveals the home address. |
| **Simpler no-account flow, chosen as the default** | Nothing to sign up for, but an address change needs a new import. |
| Own phone app | Could follow every change by itself. Two app stores and a VPN client to maintain. |

### How to talk to the name service

There is no protocol that every service speaks.

| | Trade-off |
|---|---|
| **DynDNS2 as a URL with placeholders, chosen** | DynDNS2 (`GET /nic/update?hostname=&myip=` with HTTP Basic) is the de facto standard, though never formally specified. Services differ in the path, the parameter for IPv6 and where the token goes. A URL template covers DynDNS2 and the services with their own URL, with one code path. |
| RFC 2136 (DNS UPDATE with TSIG) | The only real standard. Few free services offer it, and it needs its own DNS message and signing code. |
| Code for each service | Simple to use, but every new service or change needs a firmware update. |

The list of known services is only in the admin page, where choosing one fills in the URL. The firmware knows none.

## Design

**One source of truth.** `p2p_ddns` publishes exactly what clients can reach, from the same functions that answer
knocks: the IPv4 address only if a router mapping or a manual forward exists, and the public IPv6 address. Without
such an IPv4 path the name's IPv4 address is removed, because the WireGuard apps prefer IPv4 whenever a name has
one. After a prefix change lwIP keeps the old address for a while, so the device uses the address its router
announced last (the longest remaining preferred lifetime).

**Name in the ack.** The device adds `name` (`host:port`) to its ack only while the published addresses match the
current ones. The browser client then writes the name into the config instead of the address. Older clients ignore it.

**Reading the answer.** Services answer `good`, `nochg`, `badauth`, `911` and so on (DynDNS2), `OK`/`KO`, or plain text
with an HTTP status. All of them reduce to four results: accepted, no answer, trouble at the service, and refused.

**Old IPv4 address.** Not every service can remove an address. If clients can't use IPv4 but the name still has an
IPv4 address, the device says so in the admin page and doesn't hand out the name, because the WireGuard apps would try
IPv4 and fail.

**One button.** *Connect* knocks (which opens the router's firewall for this phone), and compares the config with the
last one saved. If it's the same, there is nothing to import. If the difference is temporary (the name is being
updated, or this network has no IPv6), it says to keep the tunnel. The WireGuard apps look a name up only when the
tunnel starts, so the page says to turn it off and on.

**Router firewall.** The device sends a small STUN packet over IPv6 from the WireGuard port every 20 s. Routers that
filter by local port only (RFC 6092, endpoint-independent) then stay open without a knock. For the others, the
knock remains.

## Security

* The password or token goes only to the URL that the admin entered: HTTPS only, a verified certificate, no redirects.
  It is never logged or sent back to the browser, and a factory reset erases it.
* Changing the URL or user name needs the password again. Someone who gets into the admin page can't send the saved
  one to their own server.
* Host names are checked, and every value is percent-encoded, so none can change the request.
* A forged or wrong DNS answer can only stop the connection. WireGuard still authenticates the device by its key.
* The client checks `name` as strictly as other endpoints before it writes a config.
* The name is public: anyone who knows it can look up the home address. The admin page says so.

## Scale

* The device updates on change, and otherwise every 25 days (some services drop names unused for 30 days, and some
  block clients that repeat an unchanged address). At most one request a minute.
* Without an answer it backs off from 1 minute to 1 hour, with random spread, so many devices don't retry together after
  an outage. If the service reports trouble it waits 30 minutes, and after a refusal a day or until the settings change.
* The name service sees one small request per change, and no traffic. There is nothing central to size or run.
* The update task exists only on devices that use a name.

## Structure

| File | Job |
|---|---|
| `p2p_ddns_core.{c,h}` | Validation, URL template, meaning of the answer, when to update. Portable, host-tested. |
| `p2p_ddns.{c,h}` | Task, HTTPS, status. |
| `p2p_tunnel.c` | Address choice, IPv6 keepalive. |
| `www/index.html` | Known services: name, URL, what to enter. |
| `p2p_signal.c`, `p2p_web.c`, `p2p_config.c` | `name` in the ack, settings API, storage. |
| `web/p2ptun-proto.js`, `web/app.js` | Use of `name`, the *Connect* flow. |
