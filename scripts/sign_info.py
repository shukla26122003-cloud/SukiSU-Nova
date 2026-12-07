#!/usr/bin/env python3
"""Print KSU_EXPECTED_SIZE / KSU_EXPECTED_HASH for a signed manager APK.

Reads the APK Signature Scheme v2 block exactly the way kernel/manager/apk_sign.c
does: first signer -> signed data -> first certificate. SIZE is that
certificate's DER length, HASH is its SHA-256.

    python3 scripts/sign_info.py NaymarSU.apk
"""
import hashlib
import struct
import sys

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
CERT_MAX_LENGTH = 1024  # same limit as apk_sign.c


def _eocd_offset(data: bytes) -> int:
    pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 0x10000 - 22))
    if pos < 0:
        raise ValueError("end of central directory not found (not a zip?)")
    return pos


def _length_prefixed(buf: bytes, pos: int):
    if pos + 4 > len(buf):
        raise ValueError("truncated length prefix")
    (n,) = struct.unpack_from("<I", buf, pos)
    start = pos + 4
    if start + n > len(buf):
        raise ValueError("length prefix runs past its container")
    return buf[start:start + n], start + n


def v2_block(data: bytes) -> bytes:
    eocd = _eocd_offset(data)
    (cd_offset,) = struct.unpack_from("<I", data, eocd + 16)
    if data[cd_offset - 16:cd_offset] != APK_SIG_BLOCK_MAGIC:
        raise ValueError("no APK signing block (APK not v2/v3 signed)")
    (size_footer,) = struct.unpack_from("<Q", data, cd_offset - 24)
    block_start = cd_offset - size_footer - 8
    (size_header,) = struct.unpack_from("<Q", data, block_start)
    if size_header != size_footer:
        raise ValueError("signing block size header/footer mismatch")
    pos, end = block_start + 8, cd_offset - 24
    while pos < end:
        (pair_len,) = struct.unpack_from("<Q", data, pos)
        (pair_id,) = struct.unpack_from("<I", data, pos + 8)
        if pair_id == V2_BLOCK_ID:
            return data[pos + 12:pos + 8 + pair_len]
        pos += 8 + pair_len
    raise ValueError("APK has no v2 signature block; the kernel only checks v2")


def first_cert(v2: bytes) -> bytes:
    signers, _ = _length_prefixed(v2, 0)
    signer, _ = _length_prefixed(signers, 0)
    signed_data, _ = _length_prefixed(signer, 0)
    _digests, pos = _length_prefixed(signed_data, 0)
    certs, _ = _length_prefixed(signed_data, pos)
    cert, _ = _length_prefixed(certs, 0)
    return cert


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as f:
        cert = first_cert(v2_block(f.read()))
    if len(cert) > CERT_MAX_LENGTH:
        print(f"error: certificate is {len(cert)} bytes, kernel limit is {CERT_MAX_LENGTH}", file=sys.stderr)
        return 1
    print(f"KSU_EXPECTED_SIZE={hex(len(cert))}")
    print(f"KSU_EXPECTED_HASH={hashlib.sha256(cert).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
