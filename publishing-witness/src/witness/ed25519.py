"""Pure-Python Ed25519 (RFC 8032) built only on hashlib.

The environment has no pip / OpenSSL bindings available, so this module
implements Ed25519 directly on the twisted Edwards curve Ed25519.

Correctness is pinned against the RFC 8032 Section 7.1 test vectors in
tests/test_ed25519_vectors.py (and can be cross-checked against any
independent Ed25519 implementation).

Curve reference:
    -p = 2**255 - 19
    - order L of the base point
    - equation -x**2 + y**2 = 1 + d * x**2 * y**2 (mod p)
    - cofactor 8
    - base point B with y = 4/5 mod p
Points are represented as affine (x, y); the identity is (0, 1).
"""

from __future__ import annotations

import hashlib
import os

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
I = pow(2, (p - 1) // 4, p)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


_BY = 4 * pow(5, p - 2, p) % p
_BX = _xrecover(_BY)
B = (_BX, _BY)
IDENT = (0, 1)


def edwards_add(P: tuple[int, int], Q: tuple[int, int]) -> tuple[int, int]:
    """Complete twisted-Edwards addition formula (works when P == Q too)."""
    x1, y1 = P
    x2, y2 = Q
    dxy = d * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * pow(1 + dxy, p - 2, p) % p
    y3 = (y1 * y2 + x1 * x2) * pow(1 - dxy, p - 2, p) % p
    return x3, y3


def scalarmult(P: tuple[int, int], e: int) -> tuple[int, int]:
    """Reference (simple recursive) scalar multiplication -- kept for tests."""
    if e == 0:
        return IDENT
    Q = scalarmult(P, e // 2)
    Q = edwards_add(Q, Q)
    if e & 1:
        Q = edwards_add(Q, P)
    return Q


def scalarmult_fast(P: tuple[int, int], e: int) -> tuple[int, int]:
    """Standard double-and-add: ~255 doubles + ~128 adds instead of ~510."""
    Q = IDENT
    while e > 0:
        if e & 1:
            Q = edwards_add(Q, P)
        P = edwards_add(P, P)
        e >>= 1
    return Q


# --- extended twisted-Edwards coordinates (ref10 style, a = -1) ----------
# A point is (X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z.
# The unified addition law below needs no field inversion, so a full scalar
# multiplication pays only one inversion (at the final affine conversion).

D2 = (2 * d) % p


def _ext(P: tuple[int, int]) -> tuple[int, int, int, int]:
    x, y = P
    return (x, y, 1, x * y % p)


def _ext_add(U: tuple[int, int, int, int],
             V: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = U
    X2, Y2, Z2, T2 = V
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * D2 * T2 % p
    D = Z1 * 2 * Z2 % p
    E = (B - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B + A) % p
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _ext_to_affine(Q: tuple[int, int, int, int]) -> tuple[int, int]:
    X, Y, Z, _ = Q
    zinv = pow(Z, p - 2, p)
    return X * zinv % p, Y * zinv % p


_EXT_IDENT = (0, 1, 1, 0)


def scalarmult_ext(P: tuple[int, int], e: int) -> tuple[int, int]:
    """Fast scalar multiplication using extended coordinates (one inversion)."""
    Q = _EXT_IDENT
    R = _ext(P)
    while e > 0:
        if e & 1:
            Q = _ext_add(Q, R)
        R = _ext_add(R, R)
        e >>= 1
    return _ext_to_affine(Q)


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(P: tuple[int, int]) -> bytes:
    x, y = P
    bits = y & ((1 << 255) - 1)
    bits |= (x & 1) << 255
    return bits.to_bytes(32, "little")


def _decodepoint(s: bytes) -> tuple[int, int]:
    """Decode a 32-byte compressed point. Raises ValueError on bad input."""
    if len(s) != 32:
        raise ValueError("compressed point must be 32 bytes")
    alpha = int.from_bytes(s, "little")
    sign = alpha >> 255
    y = alpha & ((1 << 255) - 1)
    if y >= p:
        raise ValueError("point y out of field")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = p - x
    P = (x, y)
    # Verify the point actually lies on the curve.
    if (-x * x + y * y - 1 - d * x * x * y * y) % p != 0:
        raise ValueError("point not on curve")
    return P


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _secret_expand(sk: bytes) -> tuple[int, bytes]:
    if len(sk) != 32:
        raise ValueError("secret key must be 32 bytes")
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_from_secret(sk: bytes) -> bytes:
    a, _ = _secret_expand(sk)
    return _encodepoint(scalarmult_ext(B, a))


def sign(sk: bytes, msg: bytes) -> bytes:
    """Deterministic Ed25519 signature (R = r*B, S = r + H(R,A,m)*a mod L)."""
    a, prefix = _secret_expand(sk)
    A = _encodepoint(scalarmult_ext(B, a))
    r = _hint(prefix + msg) % L
    R = scalarmult_ext(B, r)
    Renc = _encodepoint(R)
    k = _hint(Renc + A + msg) % L
    S = (r + k * a) % L
    return Renc + _encodeint(S)


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict verification; returns True only for a valid signature."""
    try:
        if len(pk) != 32 or len(sig) != 64:
            return False
        R = _decodepoint(sig[:32])
        A = _decodepoint(pk)
        S = int.from_bytes(sig[32:], "little")
        if S >= L:
            return False
        h = _hint(_encodepoint(R) + pk + msg) % L
        # S*B == R + h*A  (the "-" form of the RFC check, reordered)
        sb = scalarmult_ext(B, S)
        ha = scalarmult_ext(A, h)
        rhs = edwards_add(R, ha)
        return sb == rhs
    except (ValueError, OverflowError):
        return False


# --- key generation -------------------------------------------------------

def generate_key() -> tuple[bytes, bytes]:
    """Return (secret_key, public_key), each 32 bytes."""
    sk = os.urandom(32)
    return sk, public_from_secret(sk)
