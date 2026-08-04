"""Cryptographic primitives matching OpenTTD's vendored Monocypher.

OpenTTD secures its game connection with X25519 key exchange and Monocypher's
incremental XChaCha20-Poly1305 AEAD. Neither the AEAD construction nor its
rekey ratchet is available in the Python standard library, and the ratchet
differs from libsodium's secretstream, so the primitives are implemented here.

Every function is verified against vectors generated from the reference
implementation in src/3rdparty/monocypher/ -- see test_crypto.py.
"""

import hashlib
import hmac
import struct

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl32(v, c):
    return ((v << c) & MASK32) | (v >> (32 - c))


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha20_rounds(state):
    x = list(state)
    for _ in range(10):
        _quarter_round(x, 0, 4, 8, 12)
        _quarter_round(x, 1, 5, 9, 13)
        _quarter_round(x, 2, 6, 10, 14)
        _quarter_round(x, 3, 7, 11, 15)
        _quarter_round(x, 0, 5, 10, 15)
        _quarter_round(x, 1, 6, 11, 12)
        _quarter_round(x, 2, 7, 8, 13)
        _quarter_round(x, 3, 4, 9, 14)
    return x


def hchacha20(key, nonce16):
    """Monocypher's crypto_chacha20_h: subkey derivation for XChaCha20.

    Unlike the stream cipher this returns the raw permutation output without
    adding the original state back in.
    """
    if len(key) != 32:
        raise ValueError("hchacha20 key must be 32 bytes")
    if len(nonce16) != 16:
        raise ValueError("hchacha20 nonce must be 16 bytes")

    state = list(_SIGMA)
    state += list(struct.unpack("<8I", key))
    state += list(struct.unpack("<4I", nonce16))

    x = _chacha20_rounds(state)
    return struct.pack("<4I", *x[0:4]) + struct.pack("<4I", *x[12:16])


def chacha20_djb(key, nonce8, counter, length=None, data=None):
    """Monocypher's crypto_chacha20_djb: original DJB variant.

    8-byte nonce and a 64-bit block counter, as opposed to the IETF variant's
    12-byte nonce and 32-bit counter.

    Pass ``length`` to obtain raw keystream, or ``data`` to XOR against it.
    """
    if len(key) != 32:
        raise ValueError("chacha20 key must be 32 bytes")
    if len(nonce8) != 8:
        raise ValueError("chacha20 djb nonce must be 8 bytes")

    if data is not None:
        length = len(data)
    elif length is None:
        raise ValueError("pass either length or data")

    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<2I", nonce8))

    out = bytearray()
    block_counter = counter & MASK64
    while len(out) < length:
        state = list(_SIGMA) + key_words + [
            block_counter & MASK32,
            (block_counter >> 32) & MASK32,
        ] + nonce_words

        x = _chacha20_rounds(state)
        block = struct.pack("<16I", *[(x[i] + state[i]) & MASK32 for i in range(16)])
        out += block
        block_counter = (block_counter + 1) & MASK64

    out = bytes(out[:length])
    if data is None:
        return out
    return bytes(a ^ b for a, b in zip(data, out))


_P1305 = (1 << 130) - 5


def poly1305(key, message):
    """Standard Poly1305 one-shot MAC over ``message`` with a 32-byte key."""
    if len(key) != 32:
        raise ValueError("poly1305 key must be 32 bytes")

    r = int.from_bytes(key[0:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")

    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        # The high bit marks the block length, so a short final block is
        # unambiguous rather than being confused with a zero-padded one.
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % _P1305

    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def blake2b_64(*parts):
    """BLAKE2b with a 64-byte digest over the concatenation of ``parts``."""
    h = hashlib.blake2b(digest_size=64)
    for part in parts:
        h.update(part)
    return h.digest()


def _pad16(n):
    """Bytes needed to round ``n`` up to a multiple of 16."""
    return b"\x00" * (-n % 16)


def _lock_auth(auth_key, ad, ciphertext):
    sizes = struct.pack("<QQ", len(ad), len(ciphertext))
    return poly1305(
        auth_key,
        ad + _pad16(len(ad)) + ciphertext + _pad16(len(ciphertext)) + sizes,
    )


class AeadContext:
    """Monocypher's incremental AEAD (crypto_aead_ctx).

    The block counter never advances between records. Forward secrecy comes
    from replacing the key with fresh keystream after every record, so the two
    directions of a connection each need their own context and the records must
    be processed strictly in order.
    """

    __slots__ = ("key", "nonce", "counter")

    MAC_SIZE = 16

    def __init__(self, key, nonce24):
        """Equivalent to crypto_aead_init_x."""
        if len(key) != 32:
            raise ValueError("aead key must be 32 bytes")
        if len(nonce24) != 24:
            raise ValueError("aead nonce must be 24 bytes")

        self.key = hchacha20(key, nonce24[0:16])
        self.nonce = bytes(nonce24[16:24])
        self.counter = 0

    def _auth_key(self):
        return chacha20_djb(self.key, self.nonce, self.counter, length=64)

    def encrypt(self, plaintext, ad=b""):
        """Equivalent to crypto_aead_write. Returns (mac, ciphertext)."""
        auth_key = self._auth_key()
        ciphertext = chacha20_djb(
            self.key, self.nonce, self.counter + 1, data=plaintext
        )
        mac = _lock_auth(auth_key[0:32], ad, ciphertext)
        self.key = auth_key[32:64]
        return mac, ciphertext

    def decrypt(self, mac, ciphertext, ad=b""):
        """Equivalent to crypto_aead_read.

        Returns the plaintext, or None if the MAC does not verify. On failure
        the context is left untouched, matching the reference implementation.
        """
        auth_key = self._auth_key()
        expected = _lock_auth(auth_key[0:32], ad, ciphertext)

        # Constant-time comparison; a timing leak here would be harmless in
        # this application but there is no reason to introduce one.
        if not hmac.compare_digest(mac, expected):
            return None

        plaintext = chacha20_djb(
            self.key, self.nonce, self.counter + 1, data=ciphertext
        )
        self.key = auth_key[32:64]
        return plaintext


# --- X25519 (RFC 7748) ------------------------------------------------------

_P25519 = (1 << 255) - 19
_A24 = 121665


def _clamp_scalar(scalar):
    s = bytearray(scalar)
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    return int.from_bytes(s, "little")


def _x25519_scalarmult(scalar, u_bytes):
    k = _clamp_scalar(scalar)
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)

    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % _P25519
        aa = (a * a) % _P25519
        b = (x2 - z2) % _P25519
        bb = (b * b) % _P25519
        e = (aa - bb) % _P25519
        c = (x3 + z3) % _P25519
        d = (x3 - z3) % _P25519
        da = (d * a) % _P25519
        cb = (c * b) % _P25519
        x3 = pow((da + cb) % _P25519, 2, _P25519)
        z3 = (x1 * pow((da - cb) % _P25519, 2, _P25519)) % _P25519
        x2 = (aa * bb) % _P25519
        z2 = (e * ((aa + _A24 * e) % _P25519)) % _P25519

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    result = (x2 * pow(z2, _P25519 - 2, _P25519)) % _P25519
    return result.to_bytes(32, "little")


_BASEPOINT = b"\x09" + b"\x00" * 31


def x25519_public_key(secret_key):
    """Derive the public key for a 32-byte secret."""
    if len(secret_key) != 32:
        raise ValueError("x25519 secret must be 32 bytes")
    return _x25519_scalarmult(secret_key, _BASEPOINT)


def x25519(secret_key, peer_public_key):
    """Raw X25519 shared secret. Matches Monocypher's crypto_x25519."""
    if len(secret_key) != 32:
        raise ValueError("x25519 secret must be 32 bytes")
    if len(peer_public_key) != 32:
        raise ValueError("x25519 public key must be 32 bytes")
    return _x25519_scalarmult(secret_key, peer_public_key)
