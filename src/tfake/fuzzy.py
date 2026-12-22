"""A small fuzzy extractor: code-offset construction with a repetition code.

    Gen(w)        -> (alpha, beta)   alpha: 32-byte key, beta: public helper data
    Rep(w', beta) -> alpha           succeeds while w' is close to w

The biometric template w is a bit string of K_BITS * REP bits. A random K_BITS-bit
key k is encoded with a REP-fold repetition code C(k) and the helper data is
beta = w XOR C(k). Rep decodes (w' XOR beta) by majority vote per block, so up to
(REP-1)//2 flipped bits per block are corrected. alpha = SHA-256(k || salt).

This is for demonstrating the protocol only. A repetition code leaks a lot of
information about w; real biometric systems use BCH/LDPC codes or a
fuzzy-commitment design with a proper entropy analysis.
"""
from __future__ import annotations

import hashlib
import secrets

from .primitives import OPS

K_BITS = 128
REP = 7
TEMPLATE_BITS = K_BITS * REP  # 896 bits
SALT_LEN = 16


def _bits(b: bytes, n: int) -> list[int]:
    return [(b[i // 8] >> (7 - i % 8)) & 1 for i in range(n)]


def _bytes(bits: list[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (7 - i % 8)
    return bytes(out)


def new_template() -> bytes:
    """A fresh random 'biometric' template (stand-in for a fingerprint feature vector)."""
    return secrets.token_bytes(TEMPLATE_BITS // 8)


def noisy(template: bytes, flips_per_block: int) -> bytes:
    """Return a re-reading of the same biometric with `flips_per_block` bit errors per block."""
    bits = _bits(template, TEMPLATE_BITS)
    for blk in range(K_BITS):
        for j in secrets.SystemRandom().sample(range(REP), flips_per_block):
            bits[blk * REP + j] ^= 1
    return _bytes(bits)


def _alpha(k_bits: list[int], salt: bytes) -> bytes:
    return hashlib.sha256(b"FE" + _bytes(k_bits) + salt).digest()


def gen(w: bytes) -> tuple[bytes, bytes]:
    OPS.add("TFE")
    k = [secrets.randbits(1) for _ in range(K_BITS)]
    code = [bit for bit in k for _ in range(REP)]
    sketch = [a ^ b for a, b in zip(_bits(w, TEMPLATE_BITS), code)]
    salt = secrets.token_bytes(SALT_LEN)
    beta = _bytes(sketch) + salt
    return _alpha(k, salt), beta


def rep(w: bytes, beta: bytes) -> bytes:
    OPS.add("TFE")
    sketch, salt = beta[:-SALT_LEN], beta[-SALT_LEN:]
    diff = [a ^ b for a, b in zip(_bits(w, TEMPLATE_BITS), _bits(sketch, TEMPLATE_BITS))]
    k = [1 if sum(diff[i * REP:(i + 1) * REP]) > REP // 2 else 0 for i in range(K_BITS)]
    return _alpha(k, salt)
