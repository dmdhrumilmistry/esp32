/* p2ptun web client: protocol + crypto (no dependencies).
 *
 * Mirrors firmware/main/p2p_crypto.c and client/p2ptun_proto.py; see docs/PROTOCOL.md.
 * Works in browsers (window.P2P) and Node >= 20 (require), which the tests use.
 *
 * Primitives: X25519 (WebCrypto when available, else RFC 7748 ladder), HMAC/SHA-256 (WebCrypto),
 * ChaCha20-Poly1305 (RFC 8439) and BIP-340 Schnorr on secp256k1 (BigInt).
 */
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.P2P = api;
})(typeof self !== "undefined" ? self : globalThis, function (root) {
  "use strict";

  const NOSTR_KIND = 21820;
  const PROTO_VERSION = 1;
  const MAX_SKEW_S = 120;
  const DEFAULT_STUN = ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"];
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const subtle = root.crypto.subtle;

  // ------------------------------------------------------------------ bytes
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  function unhex(s, n) {
    if (typeof s !== "string" || !/^(?:[0-9a-fA-F]{2})*$/.test(s)) throw new Error("bad hex");
    const b = Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
    if (n !== undefined && b.length !== n) throw new Error(`expected ${n} bytes`);
    return b;
  }
  function b64(b) {
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s);
  }
  function unb64(s, n) {
    if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("bad base64");
    const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    if (n !== undefined && b.length !== n) throw new Error(`expected ${n} bytes`);
    return b;
  }
  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  const random = (n) => root.crypto.getRandomValues(new Uint8Array(n));
  const beToBig = (b) => (b.length ? BigInt("0x" + hex(b)) : 0n);
  const bigToBe = (x, n = 32) => unhex(x.toString(16).padStart(n * 2, "0"));
  const leToBig = (b) => beToBig(Uint8Array.from(b).reverse());
  const bigToLe = (x, n) => bigToBe(x, n).reverse();
  const mod = (a, m) => ((a % m) + m) % m;
  function powmod(b, e, m) {
    let r = 1n; b = mod(b, m);
    while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
    return r;
  }
  function invmod(a, m) {
    let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
    while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
    if (r0 !== 1n) throw new Error("not invertible");
    return mod(s0, m);
  }
  function ctEqual(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  // ------------------------------------------------------------------ hashes
  const sha256 = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));
  async function hmacSha256(key, msg) {
    const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, msg));
  }
  async function taggedHash(tag, ...parts) {
    const t = await sha256(enc.encode(tag));
    return sha256(concat(t, t, ...parts));
  }

  // ------------------------------------------------------------------ X25519
  const P25519 = (1n << 255n) - 19n;
  function x25519js(scalar, u) {
    const k = Uint8Array.from(scalar);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    const kn = leToBig(k);
    const ub = Uint8Array.from(u); ub[31] &= 127;
    const x1 = leToBig(ub) % P25519;
    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
    const m = (a) => mod(a, P25519);
    for (let t = 254; t >= 0; t--) {
      const kt = (kn >> BigInt(t)) & 1n;
      swap ^= kt;
      if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
      swap = kt;
      const A = m(x2 + z2), AA = m(A * A), B = m(x2 - z2), BB = m(B * B), E = m(AA - BB);
      const C = m(x3 + z3), D = m(x3 - z3), DA = m(D * A), CB = m(C * B);
      x3 = m((DA + CB) ** 2n);
      z3 = m(x1 * m((DA - CB) ** 2n));
      x2 = m(AA * BB);
      z2 = m(E * (AA + 121665n * E));
    }
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    const out = bigToLe(m(x2 * powmod(z2, P25519 - 2n, P25519)), 32);
    if (out.every((x) => x === 0)) throw new Error("x25519: low-order point");
    return out;
  }

  // WebCrypto X25519 is constant-time; the BigInt ladder is a fallback for older browsers.
  const PKCS8_X25519 = unhex("302e020100300506032b656e04220420");
  async function x25519(priv, pub) {
    try {
      const sk = await subtle.importKey("pkcs8", concat(PKCS8_X25519, priv), { name: "X25519" }, false, ["deriveBits"]);
      const pk = await subtle.importKey("raw", pub, { name: "X25519" }, false, []);
      const out = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pk }, sk, 256));
      if (out.every((x) => x === 0)) throw new Error("x25519: low-order point");
      return out;
    } catch (e) {
      if (/low-order/.test(e.message) || e.name === "OperationError") throw new Error("x25519: low-order point");
      return x25519js(priv, pub);
    }
  }
  const BASEPOINT = (() => { const b = new Uint8Array(32); b[0] = 9; return b; })();

  function wgGenKey() {
    const k = random(32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    return k;
  }
  const wgPubKey = (priv) => x25519(priv, BASEPOINT);

  // ------------------------------------------------------------------ ChaCha20-Poly1305
  function chachaBlock(key, counter, nonce) {
    const s = new Uint32Array(16);
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    const kv = new DataView(key.buffer, key.byteOffset, 32), nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
    for (let i = 0; i < 8; i++) s[4 + i] = kv.getUint32(i * 4, true);
    s[12] = counter >>> 0;
    for (let i = 0; i < 3; i++) s[13 + i] = nv.getUint32(i * 4, true);
    const w = Uint32Array.from(s);
    const rotl = (v, c) => (v << c) | (v >>> (32 - c));
    const qr = (a, b, c, d) => {
      w[a] += w[b]; w[d] = rotl(w[d] ^ w[a], 16);
      w[c] += w[d]; w[b] = rotl(w[b] ^ w[c], 12);
      w[a] += w[b]; w[d] = rotl(w[d] ^ w[a], 8);
      w[c] += w[d]; w[b] = rotl(w[b] ^ w[c], 7);
    };
    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    const out = new Uint8Array(64), ov = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (w[i] + s[i]) >>> 0, true);
    return out;
  }
  function chacha20(key, counter, nonce, data) {
    const out = new Uint8Array(data.length);
    for (let off = 0, c = counter; off < data.length; off += 64, c++) {
      const ks = chachaBlock(key, c, nonce);
      for (let i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
    }
    return out;
  }
  function poly1305(key, msg) {
    const r = leToBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    const s = leToBig(key.subarray(16, 32));
    const p = (1n << 130n) - 5n;
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
      const blk = msg.subarray(i, i + 16);
      acc = ((acc + leToBig(blk) + (1n << BigInt(8 * blk.length))) * r) % p;
    }
    return bigToLe((acc + s) & ((1n << 128n) - 1n), 16);
  }
  function aeadMacData(aad, ct) {
    const pad = (n) => new Uint8Array((16 - (n % 16)) % 16);
    const lens = new Uint8Array(16), lv = new DataView(lens.buffer);
    lv.setUint32(0, aad.length, true); lv.setUint32(8, ct.length, true);
    return concat(aad, pad(aad.length), ct, pad(ct.length), lens);
  }
  function aeadEncrypt(key, nonce, pt, aad) {
    const otk = chachaBlock(key, 0, nonce).subarray(0, 32);
    const ct = chacha20(key, 1, nonce, pt);
    return concat(ct, poly1305(otk, aeadMacData(aad, ct)));
  }
  function aeadDecrypt(key, nonce, ctTag, aad) {
    if (ctTag.length < 16) throw new Error("short ciphertext");
    const ct = ctTag.subarray(0, ctTag.length - 16), tag = ctTag.subarray(ctTag.length - 16);
    const otk = chachaBlock(key, 0, nonce).subarray(0, 32);
    if (!ctEqual(poly1305(otk, aeadMacData(aad, ct)), tag)) throw new Error("authentication failed");
    return chacha20(key, 1, nonce, ct);
  }

  // ------------------------------------------------------------------ secp256k1 / BIP-340
  const SP = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const SN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const SG = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
              0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
  function padd(a, b) {
    if (!a) return b;
    if (!b) return a;
    if (a[0] === b[0] && a[1] !== b[1]) return null;
    const lam = a[0] === b[0] && a[1] === b[1]
      ? mod(3n * a[0] * a[0] * invmod(2n * a[1], SP), SP)
      : mod((b[1] - a[1]) * invmod(b[0] - a[0], SP), SP);
    const x = mod(lam * lam - a[0] - b[0], SP);
    return [x, mod(lam * (a[0] - x) - a[1], SP)];
  }
  function pmul(p, k) {
    let r = null;
    while (k > 0n) { if (k & 1n) r = padd(r, p); p = padd(p, p); k >>= 1n; }
    return r;
  }
  function schnorrPubkey(sk) {
    const d = beToBig(sk);
    if (d <= 0n || d >= SN) throw new Error("invalid secret key");
    return bigToBe(pmul(SG, d)[0]);
  }
  async function schnorrSign(sk, msg, aux = random(32)) {
    const d0 = beToBig(sk);
    if (d0 <= 0n || d0 >= SN) throw new Error("invalid secret key");
    const P = pmul(SG, d0);
    const d = P[1] % 2n === 0n ? d0 : SN - d0;
    const px = bigToBe(P[0]);
    const t = bigToBe(d ^ beToBig(await taggedHash("BIP0340/aux", aux)));
    const k0 = beToBig(await taggedHash("BIP0340/nonce", t, px, msg)) % SN;
    if (k0 === 0n) throw new Error("bad nonce");
    const R = pmul(SG, k0);
    const k = R[1] % 2n === 0n ? k0 : SN - k0;
    const rx = bigToBe(R[0]);
    const e = beToBig(await taggedHash("BIP0340/challenge", rx, px, msg)) % SN;
    return concat(rx, bigToBe(mod(k + e * d, SN)));
  }

  // ------------------------------------------------------------------ envelope + nostr
  const AAD = enc.encode("p2ptun-v1");
  async function envelopeKey(myPriv, peerPub) {
    return hmacSha256(await x25519(myPriv, peerPub), enc.encode("p2ptun-signal-v1"));
  }
  function envelopeSeal(key, pt) {
    const nonce = random(12);
    return b64(concat(nonce, aeadEncrypt(key, nonce, pt, AAD)));
  }
  function envelopeOpen(key, content) {
    const raw = unb64(content);
    if (raw.length < 28) throw new Error("short envelope");
    return aeadDecrypt(key, raw.subarray(0, 12), raw.subarray(12), AAD);
  }
  async function nostrEvent(sk, kind, createdAt, pTag, content) {
    const pubkey = hex(schnorrPubkey(sk));
    const tags = [["p", pTag]];
    const id = await sha256(enc.encode(JSON.stringify([0, pubkey, createdAt, kind, tags, content])));
    return { id: hex(id), pubkey, created_at: createdAt, kind, tags, content, sig: hex(await schnorrSign(sk, id)) };
  }

  // ------------------------------------------------------------------ config
  // These values end up in a WireGuard config, where an extra line could make wg-quick run commands.
  const isIp = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split(".").every((n) => Number(n) < 256);
  const isNet = (s) => { const [ip, bits, more] = String(s).split("/"); return more === undefined && isIp(ip) && /^\d{1,2}$/.test(bits || "") && Number(bits) <= 32; };
  const isEndpoint = (s) => { const m = /^[A-Za-z0-9.-]{1,63}:(\d{1,5})$/.exec(s); return !!m && Number(m[1]) > 0 && Number(m[1]) < 65536; };
  const isName = (s) => isEndpoint(s) && /\.[A-Za-z][A-Za-z0-9-]*:\d+$/.test(s); // a DNS name, not an address
  const isEndpoint6 = (s) => { const m = /^\[[0-9a-fA-F:]{2,45}\]:(\d{1,5})$/.exec(s); return !!m && Number(m[1]) > 0 && Number(m[1]) < 65536; };

  // Accepts the JSON shown by the device web UI, or the whole `p2ptun.py join '...'` command.
  function parseDeviceConfig(text) {
    const a = text.indexOf("{"), b = text.lastIndexOf("}");
    if (a < 0 || b < a) throw new Error("paste the JSON shown by the device after authorizing your key");
    const c = JSON.parse(text.slice(a, b + 1));
    const d = c.device || {};
    const wgPub = b64(unb64(d.wg_pub, 32));
    unhex(d.nostr_pub, 32);
    if (!isNet(c.address) || !c.address.endsWith("/32")) throw new Error("bad address");
    if (!isIp(d.tunnel_ip || "")) throw new Error("bad tunnel_ip");
    const routes = d.routes || [];
    if (!Array.isArray(routes) || !routes.every((r) => typeof r === "string" && isNet(r))) throw new Error("bad routes");
    const relays = (c.relays || []).filter((u) => /^wss:\/\/[^\s"'<>\\]+$/.test(u));
    if (!relays.length) throw new Error("no wss:// relays in config");
    return { name: String(c.name || ""), address: c.address,
             device: { wg_pub: wgPub, nostr_pub: d.nostr_pub.toLowerCase(), tunnel_ip: d.tunnel_ip, routes }, relays };
  }

  // lan: the endpoint is the device's LAN address. The LAN is then reachable without the tunnel, and
  // routing it into the tunnel would cut the client off from the endpoint itself.
  function wgConfig(privB64, cfg, endpoint, listenPort, lan) {
    const allowed = [cfg.device.tunnel_ip + "/32", ...(lan ? [] : cfg.device.routes)].join(", ");
    return [
      "[Interface]",
      `PrivateKey = ${privB64}`,
      `Address = ${cfg.address}`,
      ...(listenPort ? [`ListenPort = ${listenPort}`] : []),
      "",
      "[Peer]",
      `PublicKey = ${cfg.device.wg_pub}`,
      `Endpoint = ${endpoint}`,
      `AllowedIPs = ${allowed}`,
      "PersistentKeepalive = 25",
      "",
    ].join("\n");
  }

  // Everything a WireGuard app has to import again if it changed. Without the private key, so it can be stored.
  const configFingerprint = (conf) => conf.split("\n").filter((l) => !l.startsWith("PrivateKey")).join("\n");

  // What to do with the config, given the one imported before (its fingerprint, or "" if none). A tunnel that is
  // only unusable right now must not be replaced: the new config would be worse.
  function importAdvice(imported, conf, pick) {
    if (imported && imported === configFingerprint(conf)) return "same";
    if (pick.lan) return "lan";
    if (!imported) return "new";
    const old = (/^Endpoint = (.*)$/m.exec(imported) || [])[1] || "";
    if (pick.noV6 && (isEndpoint6(old) || isName(old))) return "no-ipv6";
    if (isName(old) && !pick.named && !pick.manual) return "name-pending";
    return "replace";
  }

  const hostOf = (ep) => ep.slice(0, ep.lastIndexOf(":"));

  // Decide what the WireGuard app should dial. clientIp: our public IP if known (WebRTC).
  // away: use the public address even on the device's own network. clientIp6: our public IPv6, if any.
  function pickEndpoint(ack, clientIp, away, clientIp6) {
    const notes = [];
    const ep = ack.ep || "", lan = ack.lan || "", ep6 = ack.ep6 || "", name = ack.name || "";
    if ((ep && !isEndpoint(ep)) || (lan && !isEndpoint(lan)) || (ep6 && !isEndpoint6(ep6)) || (name && !isName(name))) throw new Error("the device sent an invalid address");
    // Same public IP as the device => same network (pub_ip is the device's STUN address, so this
    // also works when ep is a DNS name). Only then use the LAN address.
    const devPubIp = ack.pub_ip || (ep ? hostOf(ep) : "");
    const home = !!(lan && clientIp && devPubIp && devPubIp === clientIp);
    const direct = ack.via === "upnp" || ack.via === "natpmp" || ack.via === "manual";
    // No port mapping, but IPv6 on both sides: no NAT is in the way. The device makes the same choice when it
    // punches (handle_knock). The tunnel carries only IPv4, so routing the LAN into it can't cut off this
    // endpoint, and the config works both at home and away.
    if (!direct && ep6 && clientIp6) {
      notes.push("This config connects over IPv6, on this network and away from it. If it doesn't connect on another network, open this page there and press Connect again: that makes the device open its router's firewall for you.");
      return { endpoint: name || ep6, direct, lan: false, home, v6: true, named: !!name, notes };
    }
    if (home && !away) {
      notes.push("You're on the same network as the device, so this config uses its LAN address and only works here.");
      return { endpoint: lan, direct: true, lan: true, home, notes };
    }
    if (!ep) throw new Error("the device doesn't know a reachable address yet; try again in a minute");
    if (!direct) {
      notes.push("The device has no router port mapping (UPnP/NAT-PMP off). The stock WireGuard app can only connect if NATs on both sides cooperate. If it doesn't connect, enable UPnP/NAT-PMP on the device's router or set a port forward + endpoint override in the device UI.");
    }
    if (home) notes.push("This config is for use away from here. On this network it may not connect.");
    // The device keeps the name pointed at whatever is reachable now, so the config outlives an address change.
    const named = !!name && direct;
    return { endpoint: named ? name : ep, direct, lan: false, home, named, manual: ack.via === "manual", noV6: !direct && !!ep6 && !clientIp6, notes };
  }

  // ------------------------------------------------------------------ rendezvous
  function throwawayNostrKey() {
    for (;;) { const k = random(32); try { schnorrPubkey(k); return k; } catch (e) { /* retry */ } }
  }

  // Seal `message` with `key`, publish it to the device via every relay, and resolve with the
  // first reply that opens with `key` and passes `accept(plaintextObject)` (which may throw).
  async function exchange(cfg, key, message, accept, opts) {
    const WS = opts.WebSocket || root.WebSocket;
    const log = opts.log || (() => {});
    const esk = throwawayNostrKey();
    const epub = hex(schnorrPubkey(esk));
    const now = Math.floor(Date.now() / 1000);
    const content = envelopeSeal(key, enc.encode(JSON.stringify(message)));
    const event = await nostrEvent(esk, NOSTR_KIND, now, cfg.device.nostr_pub, content);
    const subId = hex(random(4));
    return new Promise((resolve, reject) => {
      const sockets = [];
      let done = false, closed = 0;
      const finish = (err, val) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        for (const s of sockets) { try { s.close(); } catch (e) { /* ignore */ } }
        if (err) reject(err); else resolve(val);
      };
      const timer = setTimeout(() => finish(new Error(opts.timeoutMessage || "No answer from the device.")),
                               opts.timeoutMs || 25000);
      const onGone = (url) => {
        if (done) return; // we closed it ourselves
        log(`relay ${url} closed`);
        if (++closed === cfg.relays.length) finish(new Error("could not reach any relay"));
      };
      for (const url of cfg.relays) {
        let ws;
        try { ws = new WS(url); } catch (e) { onGone(url); continue; }
        sockets.push(ws);
        ws.onopen = () => {
          ws.send(JSON.stringify(["REQ", subId, { kinds: [NOSTR_KIND], "#p": [epub], since: now - MAX_SKEW_S }]));
          ws.send(JSON.stringify(["EVENT", event]));
          log(`sent via ${url}`);
        };
        ws.onmessage = (m) => {
          let msg;
          try { msg = JSON.parse(typeof m.data === "string" ? m.data : dec.decode(m.data)); } catch (e) { return; }
          if (msg[0] === "OK" && msg[1] === event.id && msg[2] === false) log(`${url} rejected the message: ${msg[3] || ""}`);
          if (msg[0] !== "EVENT" || msg.length !== 3) return;
          const ev = msg[2];
          if (!ev || ev.kind !== NOSTR_KIND || ev.pubkey !== cfg.device.nostr_pub) return;
          let reply;
          try { reply = JSON.parse(dec.decode(envelopeOpen(key, ev.content))); } catch (e) { return; } // not for us
          try { const v = accept(reply); if (v !== undefined) finish(null, v); } catch (e) { finish(e); }
        };
        ws.onerror = () => log(`relay ${url} error`);
        ws.onclose = () => onGone(url);
      }
    });
  }

  function fresh(m) {
    if (Math.abs(m.ts - Date.now() / 1000) > MAX_SKEW_S) throw new Error("stale reply (check this device's clock)");
  }

  function parseAck(pt, nonce) {
    const m = JSON.parse(dec.decode(pt));
    if (m.v !== PROTO_VERSION || m.t !== "ack" || m.n !== nonce) throw new Error("not our ack");
    fresh(m);
    return m;
  }

  // Knock with this client's WireGuard key and resolve with the device's ack ({ep, via, lan, ep6}).
  async function rendezvous(cfg, privKey, opts = {}) {
    const key = await envelopeKey(privKey, unb64(cfg.device.wg_pub, 32));
    const nonce = hex(random(8));
    const knock = { v: PROTO_VERSION, t: "knock", ts: Math.floor(Date.now() / 1000), n: nonce };
    if (opts.ep) knock.ep = opts.ep;
    if (opts.ep6) knock.ep6 = opts.ep6;
    if (opts.lan) knock.lan = opts.lan;
    return exchange(cfg, key, knock, (m) => {
      if (m.v !== PROTO_VERSION || m.t !== "ack" || m.n !== nonce) return undefined;
      fresh(m);
      return m;
    }, { timeoutMessage: "No answer from the device. Is it online, is this key authorized (and not blocked), and is this device's clock correct?", ...opts });
  }

  // ------------------------------------------------------------------ pairing (invites)
  function b64urlDecode(s) {
    if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("bad invite encoding");
    const b = s.replace(/-/g, "+").replace(/_/g, "/");
    return unb64(b + "===".slice((b.length + 3) % 4));
  }

  // Accepts the invite link (…#p2ptun=…), just the fragment, or the bare base64url blob.
  function parseInvite(text) {
    const t = String(text).trim();
    const m = /(?:#|^|[?&])p2ptun=([A-Za-z0-9_-]+)/.exec(t) || /^([A-Za-z0-9_-]{40,})$/.exec(t);
    if (!m) throw new Error("not a p2ptun invite");
    const inv = JSON.parse(dec.decode(b64urlDecode(m[1])));
    if (inv.v !== 1) throw new Error("unsupported invite version");
    const secret = b64urlDecode(inv.secret || "");
    if (secret.length !== 16) throw new Error("bad invite secret");
    const cfg = parseDeviceConfig(JSON.stringify({ ...inv, address: "0.0.0.0/32" }));
    delete cfg.address;
    return { name: String(inv.name || ""), secret, cfg };
  }

  async function pairKey(secret) { return hmacSha256(secret, enc.encode("p2ptun-pair-v1")); }

  // Send this client's public key sealed with the invite secret. Resolves with the full client
  // config ({name, address, device, relays}) on success; rejects with the device's error.
  async function pair(invite, privKey, opts = {}) {
    const key = await pairKey(invite.secret);
    const nonce = hex(random(8));
    const msg = { v: PROTO_VERSION, t: "pair", ts: Math.floor(Date.now() / 1000), n: nonce,
                  pub: b64(await wgPubKey(privKey)) };
    const reply = await exchange(invite.cfg, key, msg, (m) => {
      if (m.v !== PROTO_VERSION || m.n !== nonce) return undefined;
      fresh(m);
      if (m.t === "pair-error") throw new Error("Pairing refused by the device: " + String(m.error || "unknown reason"));
      if (m.t !== "paired" || !isNet(m.address) || !m.address.endsWith("/32")) return undefined;
      return m;
    }, { timeoutMessage: "No answer from the device. Is it online, and is the invite still valid (15 minutes, single use)?", ...opts });
    return { ...invite.cfg, name: String(reply.name || invite.name), address: reply.address };
  }

  // The public address in a WebRTC candidate: { v4 } from STUN, { v6 } if it's a global address (2000::/3;
  // without NAT it may only show up as a "host" candidate), otherwise null.
  function candidateIp(line) {
    const m = / ([0-9a-fA-F.:]+) \d+ typ (srflx|host)/.exec(line || "");
    if (!m) return null;
    if (m[2] === "srflx" && isIp(m[1])) return { v4: m[1] };
    return /^[23][0-9a-fA-F]{3}:[0-9a-fA-F:]+$/.test(m[1]) ? { v6: m[1] } : null;
  }

  // Public addresses of this browser via WebRTC STUN: {v4, v6}, each null if unavailable.
  function publicIpsWebRTC(stunUrls = DEFAULT_STUN, timeoutMs = 3000) {
    const ips = { v4: null, v6: null };
    if (!root.RTCPeerConnection) return Promise.resolve(ips);
    return new Promise((resolve) => {
      let pc, t;
      const end = () => { clearTimeout(t); try { pc.close(); } catch (e) { /* ignore */ } resolve(ips); };
      try { pc = new root.RTCPeerConnection({ iceServers: [{ urls: stunUrls }] }); } catch (e) { resolve(ips); return; }
      t = setTimeout(end, timeoutMs);
      pc.onicecandidate = (e) => {
        if (!e.candidate) { end(); return; } // that was all of them
        Object.assign(ips, candidateIp(e.candidate.candidate));
        if (ips.v4 && ips.v6) end();
      };
      pc.createDataChannel("p2ptun");
      pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(end);
    });
  }

  // ------------------------------------------------------------------ key storage (optional passphrase)
  async function lockKey(priv, passphrase) {
    const salt = random(16), iv = random(12);
    const base = await subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    const k = await subtle.deriveKey({ name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" }, base,
                                     { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, k, priv));
    return { alg: "pbkdf2-sha256-310000/aes-256-gcm", salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  }
  async function unlockKey(locked, passphrase) {
    const base = await subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    const k = await subtle.deriveKey({ name: "PBKDF2", salt: unb64(locked.salt), iterations: 310000, hash: "SHA-256" },
                                     base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: unb64(locked.iv) }, k, unb64(locked.ct)));
    } catch (e) {
      throw new Error("wrong passphrase");
    }
  }

  return {
    NOSTR_KIND, PROTO_VERSION, DEFAULT_STUN,
    hex, unhex, b64, unb64,
    x25519, x25519js, wgGenKey, wgPubKey,
    aeadEncrypt, aeadDecrypt, chachaBlock, poly1305,
    schnorrPubkey, schnorrSign, nostrEvent,
    envelopeKey, envelopeSeal, envelopeOpen,
    parseDeviceConfig, wgConfig, configFingerprint, importAdvice, pickEndpoint,
    parseAck, rendezvous, candidateIp, publicIpsWebRTC,
    parseInvite, pairKey, pair,
    lockKey, unlockKey,
  };
});
