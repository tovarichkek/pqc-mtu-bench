"""Transcript-bound keys and client key confirmation for the toy protocol."""

from __future__ import annotations

import hashlib
import hmac

CONTEXT = b"pqc-mtu-bench/v2"
KEY_BYTES = 32


def derive_keys(
    mode: str, shared_secret: bytes, hello: bytes, reply: bytes
) -> tuple[bytes, bytes, bytes]:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    context = CONTEXT + b"/" + mode.encode("ascii")
    framed = b"".join(len(field).to_bytes(4, "big") + field for field in (context, hello, reply))
    transcript = hashlib.sha256(framed).digest()
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_BYTES,
        salt=transcript,
        info=context + b"/session-and-confirmation",
    ).derive(shared_secret)
    return material[:KEY_BYTES], material[KEY_BYTES:], transcript


def confirmation_tag(key: bytes, transcript: bytes) -> bytes:
    return hmac.digest(key, CONTEXT + b"/client-finish/" + transcript, "sha256")


def verify_confirmation(expected: bytes, received: bytes) -> None:
    if not hmac.compare_digest(expected, received):
        raise ValueError("M3: key confirmation failed")
