#!/usr/bin/env python3
"""Generate a small seed corpus for the decoder fuzz target.

These are structurally valid messages for each decoder, not just random
bytes. That gets the fuzzer past the length/magic checks immediately and
lets it spend its budget on field boundaries. The demo bundle is not
included because it is ~1 MiB and random per provisioning; run the fuzz
job after provisioning if you want that seed locally.

Usage: python3 fuzz/seeds/generate.py [out_dir]
"""

import hashlib
import os
import struct
import sys

out_dir = sys.argv[1] if len(sys.argv) > 1 else "fuzz/corpus/decode"
os.makedirs(out_dir, exist_ok=True)


def write(name: str, data: bytes) -> None:
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)


# Packet: [id: u16 BE][payload].
write("packet", b"\x00\x01hello")
write("packet_empty", b"\x00\x00")

# EncryptedMessage: [version][nonce_len][tag_len][nonce][ciphertext||tag].
write(
    "encrypted",
    bytes([1, 12, 16]) + bytes([0x01]) * 12 + bytes([0xAB]) * (4 + 16),
)
write(
    "full_packet",
    b"\x00\x01" + bytes([1, 12, 16]) + bytes(12) + bytes([0x11]) * (3 + 16),
)

# Pad file: header fields committed with SHA-256 over a domain separator,
# the epoch, id, direction, length, creation time, and body (format v2).
pad_id = bytes(range(16))
direction = 0
body = bytes([0x5A]) * 16
created_at = 1_234_567_890
epoch = 7
preimage = (
    b"tcp-udp padfile commitment v2"
    + epoch.to_bytes(8, "big")
    + pad_id
    + bytes([direction])
    + struct.pack(">Q", len(body))
    + struct.pack(">Q", created_at)
    + body
)
commitment = hashlib.sha256(preimage).digest()
write(
    "padfile",
    b"OTP1"
    + bytes([2])
    + pad_id
    + bytes([direction])
    + struct.pack(">Q", len(body))
    + struct.pack(">Q", created_at)
    + struct.pack(">Q", epoch)
    + commitment
    + body,
)

# SessionRequest with the test KEM algorithm id (0xFFFF, test-kem feature).
# [version][alg][profile][client_nonce][pad_a][pad_b][timestamp][ct].
request = (
    bytes([1])
    + struct.pack(">H", 0xFFFF)
    + bytes([1])  # OtpRequired
    + bytes(range(32))
    + bytes([0xA1]) * 16
    + bytes([0xB2]) * 16
    + struct.pack(">Q", 1_800_000_000)
    + bytes([0x42]) * 32
)
write("handshake_request", request)

# SessionResponse: [version][alg][client_nonce][server_nonce][confirm_tag].
response = (
    bytes([1])
    + struct.pack(">H", 0xFFFF)
    + bytes(range(32))
    + bytes([0x22]) * 32
    + bytes([0x33]) * 32
)
write("handshake_response", response)

# Bundle header that reaches the signature check with the fuzz target's
# fixed zero anchor. The anchor fingerprint is SHA-256 of the 32 zero bytes,
# not zero itself. The empty signature then fails, but the path is exercised.
anchor_fingerprint = hashlib.sha256(bytes(32)).digest()
write(
    "bundle_header",
    b"OTPB"
    + bytes([1])
    + struct.pack(">H", 0x0102)
    + anchor_fingerprint
    + struct.pack(">I", 0)
    + struct.pack(">I", 0),
)
