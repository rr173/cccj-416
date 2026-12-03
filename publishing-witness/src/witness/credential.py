"""Printable credentials and the printer's offline verifier.

A credential is the only thing a printer needs, together with the
preconfigured map {witness_id -> Ed25519 public key}. No network access is
involved in verification.

A credential is valid for (book_id, value) iff it contains ACCEPTED
statements for that exact book and value, signed by at least QUORUM_SIZE
DISTINCT witnesses whose public keys are in the trust anchor. Once such a
credential exists, printing is irrevocable -- the protocol guarantees no
credential for a different value on the same book can ever verify.
"""

from __future__ import annotations

from . import ed25519 as ed
from . import messages as msg
from .node import QUORUM_SIZE


class VerificationError(Exception):
    pass


def build_credential(book_id: str, value: bytes,
                     accept_responses: list[dict]) -> dict:
    """Assemble a credential from successful ACCEPT/REPLAY responses.

    Only responses whose signed statement actually covers (book_id, value)
    are included; duplicate witnesses are collapsed to one entry.
    """
    entries: dict[str, dict] = {}
    for resp in accept_responses:
        if not resp.get("ok"):
            continue
        stmt = bytes.fromhex(resp["accepted_statement_hex"])
        sig = bytes.fromhex(resp["signature_hex"])
        b, ballot, stmt_value = msg.parse_accepted_statement(stmt)
        if b != book_id or stmt_value != value:
            continue
        entries[resp["witness_id"]] = {
            "witness_id": resp["witness_id"],
            "ballot": list(ballot),
            "statement_hex": stmt.hex(),
            "signature_hex": sig.hex(),
        }
    return {
        "book_id": book_id,
        "value_hex": value.hex(),
        "entries": list(entries.values()),
    }


def verify_credential(credential: dict,
                      trust_anchors: dict[str, bytes],
                      expected_book: str | None = None,
                      expected_value: bytes | None = None) -> None:
    """Raise VerificationError unless the credential is fully valid.

    trust_anchors maps witness_id -> 32-byte Ed25519 public key.
    """
    book = credential.get("book_id")
    if not isinstance(book, str):
        raise VerificationError("credential missing book_id")
    if expected_book is not None and book != expected_book:
        raise VerificationError("book_id mismatch")
    try:
        value = bytes.fromhex(credential.get("value_hex", ""))
    except ValueError:
        raise VerificationError("bad value_hex")
    if expected_value is not None and value != expected_value:
        raise VerificationError("value mismatch")

    entries = credential.get("entries", [])
    if len(entries) < QUORUM_SIZE:
        raise VerificationError(
            f"only {len(entries)} witness statement(s), need {QUORUM_SIZE}")

    seen_witnesses: set[str] = set()
    for entry in entries:
        wid = entry.get("witness_id")
        if wid in seen_witnesses:
            raise VerificationError(f"duplicate witness entry {wid}")
        seen_witnesses.add(wid)
        pk = trust_anchors.get(wid)
        if pk is None:
            raise VerificationError(f"unknown witness {wid}, not in trust anchors")
        try:
            stmt = bytes.fromhex(entry["statement_hex"])
            sig = bytes.fromhex(entry["signature_hex"])
        except (KeyError, ValueError):
            raise VerificationError(f"malformed entry from {wid}")
        # The signed statement must parse and cover the exact book and value.
        try:
            stmt_book, _ballot, stmt_value = msg.parse_accepted_statement(stmt)
        except ValueError as exc:
            raise VerificationError(f"undecodable statement from {wid}: {exc}")
        if stmt_book != book or stmt_value != value:
            raise VerificationError(
                f"statement from {wid} covers a different book/value")
        if not ed.verify(pk, stmt, sig):
            raise VerificationError(f"invalid signature from {wid}")


def is_valid(credential: dict, trust_anchors: dict[str, bytes],
             expected_book: str | None = None,
             expected_value: bytes | None = None) -> bool:
    try:
        verify_credential(credential, trust_anchors,
                          expected_book, expected_value)
        return True
    except VerificationError:
        return False
