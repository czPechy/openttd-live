"""Verify ottd_crypto against vectors from OpenTTD's vendored Monocypher.

vectors.txt is produced by genvec.cpp, which links the reference
implementation directly:

    g++ -O2 -std=c++17 -I<ottd>/src/3rdparty/monocypher genvec.cpp \
        <ottd>/src/3rdparty/monocypher/monocypher.cpp -o genvec && ./genvec

Run: python3 test_crypto.py
"""

import pathlib
import struct
import sys

import ottd_crypto as C

VECTORS = {}
for line in (pathlib.Path(__file__).parent / "vectors.txt").read_text().splitlines():
    if not line.strip():
        continue
    label, value = line.split()
    VECTORS[label] = bytes.fromhex(value)

failures = []
checks = 0


def check(name, got, want):
    global checks
    checks += 1
    if got != want:
        failures.append(f"{name}\n  got  {got.hex()}\n  want {want.hex()}")


# Same deterministic inputs as genvec.cpp.
key = bytes((i * 7 + 1) & 0xFF for i in range(32))
nonce24 = bytes((i * 3 + 5) & 0xFF for i in range(24))
msg = bytes((i * 11 + 3) & 0xFF for i in range(80))

check("hchacha20", C.hchacha20(key, nonce24[0:16]), VECTORS["hchacha20"])

check(
    "chacha20_djb counter=0",
    C.chacha20_djb(key, nonce24[16:24], 0, length=64),
    VECTORS["chacha20_djb_ctr0"],
)
check(
    "chacha20_djb counter=1",
    C.chacha20_djb(key, nonce24[16:24], 1, length=64),
    VECTORS["chacha20_djb_ctr1"],
)

check("poly1305", C.poly1305(key, msg), VECTORS["poly1305"])

blake_input = bytes((i * 5 + 9) & 0xFF for i in range(96))
check("blake2b-512", C.blake2b_64(blake_input), VECTORS["blake2b64"])

secret = bytes((i + 20) & 0xFF for i in range(32))
check("x25519 public key", C.x25519_public_key(secret), VECTORS["x25519_pub"])
check(
    "x25519 shared secret",
    C.x25519(secret, VECTORS["x25519_peer_pub"]),
    VECTORS["x25519_shared"],
)

# The incremental AEAD, three records, exercising the rekey ratchet.
ctx = C.AeadContext(key, nonce24)
records = []
for rec in range(3):
    length = 10 + rec * 17
    plaintext = msg[:length]
    mac, ciphertext = ctx.encrypt(plaintext)
    check(f"aead record {rec} mac", mac, VECTORS[f"aead_rec{rec}_len{length}_mac"])
    check(f"aead record {rec} ciphertext", ciphertext, VECTORS[f"aead_rec{rec}_ct"])
    records.append((mac, ciphertext, plaintext))

# Decryption must walk the same ratchet and recover the plaintext.
ctx = C.AeadContext(key, nonce24)
for rec, (mac, ciphertext, plaintext) in enumerate(records):
    got = ctx.decrypt(mac, ciphertext)
    if got is None:
        failures.append(f"aead record {rec} decrypt: MAC rejected a valid record")
        checks += 1
    else:
        check(f"aead record {rec} roundtrip", got, plaintext)

# A tampered MAC must be rejected, and must not advance the ratchet.
ctx = C.AeadContext(key, nonce24)
mac, ciphertext, plaintext = records[0]
bad_mac = bytes([mac[0] ^ 0x01]) + mac[1:]
checks += 1
if ctx.decrypt(bad_mac, ciphertext) is not None:
    failures.append("aead: tampered MAC was accepted")
checks += 1
if ctx.decrypt(mac, ciphertext) != plaintext:
    failures.append("aead: ratchet advanced despite a rejected record")

print(f"{checks - len(failures)}/{checks} checks passed")
if failures:
    print()
    for f in failures:
        print(f"FAIL {f}")
    sys.exit(1)
print("all primitives match the Monocypher reference")
