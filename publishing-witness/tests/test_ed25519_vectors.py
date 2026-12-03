"""Ed25519 correctness tests.

Strategy (the sandbox has no pip, but OpenSSL 3.x is installed):
  * Tests 1-3 below reproduce RFC 8032 section 7.1 vectors byte-for-byte,
    including the published expected signature strings.
  * For longer inputs (where hand-transcribed RFC hex is error-prone) the
    test compares this implementation's signatures against an independent
    implementation: the system `openssl pkeyutl -sign -rawin`.
  * Plus round-trip, tamper-rejection and determinism checks.
"""

import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness import ed25519 as ed

# Exact RFC 8032 section 7.1 test vectors (secret key, message, signature).
RFC_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# RFC 8032 TEST 5 message (the full 64-byte message). The expected signature
# is cross-checked against OpenSSL instead of a hand-copied hex string.
RFC_TEST5 = (
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
)

_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def openssl_available() -> bool:
    return shutil.which("openssl") is not None


def openssl_sign(sk: bytes, msg: bytes) -> bytes:
    der_path = "/tmp/_edtest_key.der"
    msg_path = "/tmp/_edtest_msg.bin"
    sig_path = "/tmp/_edtest_sig.bin"
    with open(der_path, "wb") as f:
        f.write(_PKCS8_PREFIX + sk)
    with open(msg_path, "wb") as f:
        f.write(msg)
    r = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin",
         "-inkey", der_path, "-in", msg_path, "-out", sig_path],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"openssl sign failed: {r.stderr}")
    with open(sig_path, "rb") as f:
        return f.read()


def main() -> int:
    failures = 0

    # 1) Exact RFC 8032 vectors.
    for i, (sk_hex, msg_hex, expected_hex) in enumerate(RFC_VECTORS, start=1):
        sk, msg, expected = bytes.fromhex(sk_hex), bytes.fromhex(msg_hex), bytes.fromhex(expected_hex)
        sig = ed.sign(sk, msg)
        ok = sig == expected and ed.verify(ed.public_from_secret(sk), msg, sig)
        print(f"RFC 8032 test {i}: exact vector match = {ok}")
        failures += not ok

    # 2) Long-message cross-validation against OpenSSL (independent impl).
    if openssl_available():
        sk5, msg5 = bytes.fromhex(RFC_TEST5[0]), bytes.fromhex(RFC_TEST5[1])
        cross_cases = [("RFC test5 (64B)", sk5, msg5)]
        rng = os.urandom
        cross_cases += [
            (f"random {n}B", ed.generate_key()[0], rng(n))
            for n in (1, 31, 32, 33, 63, 64, 65, 200, 1023)
        ]
        for name, sk, msg in cross_cases:
            mine = ed.sign(sk, msg)
            ref = openssl_sign(sk, msg)
            same = mine == ref
            ver = ed.verify(ed.public_from_secret(sk), msg, mine)
            print(f"openssl cross-check {name}: signatures equal = {same}, self-verify = {ver}")
            failures += not (same and ver)
    else:
        print("openssl not found; long-message cross-check skipped")

    # 3) Tamper rejection.
    sk, pk = ed.generate_key()
    msg = b"ISBN 978-0-000-00000-0 | cover-digest X"
    sig = ed.sign(sk, msg)
    bad = [
        (pk, b"other message", sig),
        (pk, msg, sig[:-1] + bytes([sig[-1] ^ 1])),
        (pk, msg, b"\x00" * 64),
        (b"\x00" * 32, msg, sig),
        (pk, msg, sig + b"x"),
    ]
    for j, (q, m, s) in enumerate(bad):
        if ed.verify(q, m, s):
            print(f"tamper case {j}: WRONGLY ACCEPTED")
            failures += 1
    print("tamper rejection: ok (5 cases)")

    # 4) Determinism and malformed-length handling.
    assert ed.sign(sk, msg) == ed.sign(sk, msg)
    assert not ed.verify(pk, msg, b"short")
    print("determinism / malformed-length: ok")

    print("ALL PASS" if failures == 0 else f"{failures} FAILURE(S)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
