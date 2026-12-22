"""Cryptographic primitives used by the scheme, plus an operation counter.

Design choices (the paper leaves them unspecified, see docs/implementation_notes.md):
  * Curve: NIST P-256 (secp256r1), via the `cryptography` package (OpenSSL backend).
  * Hash h(.): SHA-256, 32-byte output. Concatenation `a || b` is encoded with a
    4-byte length prefix per field so that different splits never collide.
  * XOR with an elliptic-curve point uses the point's 32-byte x-coordinate.
  * Every XOR operand is 32 bytes (scalars, identities, hashes, x-coordinates).
"""
from __future__ import annotations

import contextlib
import hashlib
import secrets
from collections import defaultdict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURVE = ec.SECP256R1()
# Order n of the P-256 base point.
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
L = 32  # bytes of every hash / scalar / identity / x-coordinate


# --------------------------------------------------------------------------
# Operation counter: counts Th, Tecm, TFE per party, to compare with Table 5.
# --------------------------------------------------------------------------
class OpCounter:
    def __init__(self) -> None:
        self.enabled = True
        self.actor = "setup"
        self.counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    def add(self, op: str) -> None:
        if self.enabled:
            self.counts[self.actor][op] += 1

    @contextlib.contextmanager
    def as_actor(self, actor: str):
        prev, self.actor = self.actor, actor
        try:
            yield
        finally:
            self.actor = prev

    def reset(self) -> None:
        self.counts.clear()

    def snapshot(self) -> dict[str, dict[str, int]]:
        return {a: dict(c) for a, c in self.counts.items()}


OPS = OpCounter()


# --------------------------------------------------------------------------
# Byte helpers
# --------------------------------------------------------------------------
def xor(*parts: bytes) -> bytes:
    """Bitwise XOR of equal-length byte strings."""
    n = len(parts[0])
    for p in parts:
        if len(p) != n:
            raise ValueError(f"XOR length mismatch: {[len(q) for q in parts]}")
    out = bytearray(parts[0])
    for p in parts[1:]:
        for i, b in enumerate(p):
            out[i] ^= b
    return bytes(out)


def i2b(x: int, n: int = L) -> bytes:
    return x.to_bytes(n, "big")


def b2i(b: bytes) -> int:
    return int.from_bytes(b, "big")


def ts_bytes(t_ms: int) -> bytes:
    return t_ms.to_bytes(8, "big")


# --------------------------------------------------------------------------
# Hash
# --------------------------------------------------------------------------
def h(*parts: bytes) -> bytes:
    """h(p1 || p2 || ...) with unambiguous length-prefixed encoding. Counted as 1 Th."""
    OPS.add("Th")
    m = hashlib.sha256()
    for p in parts:
        m.update(len(p).to_bytes(4, "big"))
        m.update(p)
    return m.digest()


# --------------------------------------------------------------------------
# Elliptic curve
# --------------------------------------------------------------------------
class Scalar:
    """A secret scalar r in Z_n^*, kept together with its OpenSSL key object."""

    __slots__ = ("value", "_key")

    def __init__(self, value: int) -> None:
        if not 1 <= value < N:
            raise ValueError("scalar out of range")
        self.value = value
        self._key = ec.derive_private_key(value, CURVE)

    @classmethod
    def random(cls) -> "Scalar":
        return cls(secrets.randbelow(N - 1) + 1)

    @classmethod
    def from_bytes(cls, b: bytes) -> "Scalar":
        return cls(b2i(b))

    def to_bytes(self) -> bytes:
        return i2b(self.value)

    def times_P(self) -> bytes:
        """r . P, returned as a 33-byte compressed point. Counted as 1 Tecm."""
        OPS.add("Tecm")
        return self._key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        )

    def times(self, point: bytes) -> bytes:
        """r . Q for a public point Q; returns the 32-byte x-coordinate. Counted as 1 Tecm.

        Every product of two parties' values in the scheme (D0, Rig, Rsu, D8 ...) is
        only ever hashed or XORed, so the x-coordinate is sufficient.
        """
        OPS.add("Tecm")
        pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, point)
        return self._key.exchange(ec.ECDH(), pub)


def rand_bytes(n: int = L) -> bytes:
    return secrets.token_bytes(n)
