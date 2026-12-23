"""Minimal WireGuard initiator (Noise IKpsk2), so tests can send the firmware any packet, twice if needed."""
import hashlib
import hmac
import os
import socket
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def H(*parts):
    return hashlib.blake2s(b"".join(parts)).digest()


def mac(key, data):
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def kdf(ck, data, n):
    t0, out, last = hmac.new(ck, data, hashlib.blake2s).digest(), [], b""
    for i in range(1, n + 1):
        last = hmac.new(t0, last + bytes([i]), hashlib.blake2s).digest()
        out.append(last)
    return out


def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def dh(priv, pub):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def seal(key, counter, data, ad=b""):
    return ChaCha20Poly1305(key).encrypt(b"\0" * 4 + struct.pack("<Q", counter), data, ad)


def unseal(key, counter, data, ad=b""):
    return ChaCha20Poly1305(key).decrypt(b"\0" * 4 + struct.pack("<Q", counter), data, ad)


def checksum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ping(src, dst, seq):
    icmp = struct.pack(">BBHHH", 8, 0, 0, 0x1234, seq) + b"p2ptun test ping"
    icmp = icmp[:2] + struct.pack(">H", checksum(icmp)) + icmp[4:]
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), seq, 0, 64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:] + icmp


class WgClient:
    def __init__(self, device_pub, address):
        self.key = X25519PrivateKey.generate()
        self.pub, self.device_pub, self.address = raw(self.key.public_key()), device_pub, address
        self.sock = self.new_socket()
        self.send_key = None

    def new_socket(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.connect(self.address)
        s.settimeout(3)
        return s

    def initiation(self):
        self.index, self.eph = os.urandom(4), X25519PrivateKey.generate()
        ck = H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
        h = H(H(ck, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), self.device_pub)
        e = raw(self.eph.public_key())
        ck, h = kdf(ck, e, 1)[0], H(h, e)
        ck, k = kdf(ck, dh(self.eph, self.device_pub), 2)
        static = seal(k, 0, self.pub, h)
        h = H(h, static)
        ck, k = kdf(ck, dh(self.key, self.device_pub), 2)
        now = time.time()
        stamp = seal(k, 0, struct.pack(">QI", 0x400000000000000A + int(now), int(now % 1 * 1e9)), h)
        self.ck, self.h = ck, H(h, stamp)
        msg = b"\1\0\0\0" + self.index + e + static + stamp
        return msg + mac(H(b"mac1----", self.device_pub), msg) + b"\0" * 16

    def handshake(self):
        """One attempt. True when the device accepted us."""
        self.sock.send(self.initiation())
        r = self._receive(2)
        if r is None:
            return False
        e, empty = r[12:44], r[44:60]
        ck, h = kdf(self.ck, e, 1)[0], H(self.h, e)
        ck = kdf(ck, dh(self.eph, e), 1)[0]
        ck = kdf(ck, dh(self.key, e), 1)[0]
        ck, t, k = kdf(ck, b"\0" * 32, 3)
        unseal(k, 0, empty, H(h, t))
        self.send_key, self.recv_key = kdf(ck, b"", 2)
        self.peer_index, self.counter = r[4:8], 0
        return True

    def _receive(self, kind):
        end = time.time() + 3
        while time.time() < end:
            try:
                r = self.sock.recv(2048)
            except socket.timeout:
                return None
            if r[0] == kind and (r[8:12] if kind == 2 else r[4:8]) == self.index:
                return r
        return None

    def data(self, packet=b""):
        """An encrypted packet, ready to send. Without content it's a keepalive."""
        packet += b"\0" * (-len(packet) % 16)
        c = self.counter
        self.counter += 1
        return b"\4\0\0\0" + self.peer_index + struct.pack("<Q", c) + seal(self.send_key, c, packet)

    def receive(self):
        """Next decrypted packet with content, or None."""
        while (r := self._receive(4)) is not None:
            try:
                p = unseal(self.recv_key, struct.unpack("<Q", r[8:16])[0], r[16:])
            except InvalidTag:
                continue
            if p:
                return p
        return None

    def ping(self, src, dst, seq):
        self.sock.send(self.data(ping(src, dst, seq)))
        p = self.receive()
        return p is not None and p[20] == 0 and p[12:16] == socket.inet_aton(dst) and struct.unpack(">H", p[26:28])[0] == seq
