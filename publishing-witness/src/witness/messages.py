"""Canonical encoding of the statements witnesses sign.

Signed statements use a length-prefixed binary encoding (never JSON), so a
signature means one exact byte string. Every field is framed with a 4-byte
big-endian length to remove parsing ambiguity.

Statement types:

  ACCEPTED-v1: a witness durably accepted (book_id, ballot) -> value.
      Two such statements from distinct witnesses are a printable credential.
  PROMISE-v1 : a witness promised not to accept ballots below `ballot` for
      book_id, and reports any previously accepted proposal.

A ballot is (number: uint64, proposer_id: utf-8). Total ordering is the
lexicographic ordering of the pair.
"""

from __future__ import annotations

ACCEPTED_PREFIX = b"ACCEPTED-v1"
PROMISE_PREFIX = b"PROMISE-v1"
EMPTY = b"\x00" * 0


def _frame(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def ballot_to_bytes(ballot: tuple[int, str]) -> bytes:
    num, proposer_id = ballot
    return _frame(num.to_bytes(8, "big")) + _frame(proposer_id.encode("utf-8"))


def ballot_compare(b1: tuple[int, str], b2: tuple[int, str]) -> int:
    """Lexicographic ballot order; returns -1/0/1."""
    if b1 < b2:
        return -1
    if b1 > b2:
        return 1
    return 0


def accepted_statement(book_id: str,
                       ballot: tuple[int, str],
                       value: bytes) -> bytes:
    return (
        ACCEPTED_PREFIX
        + _frame(book_id.encode("utf-8"))
        + _frame(ballot_to_bytes(ballot))
        + _frame(value)
    )


def promise_statement(book_id: str,
                      ballot: tuple[int, str],
                      accepted_ballot: tuple[int, str] | None,
                      accepted_value: bytes | None) -> bytes:
    if accepted_ballot is None:
        ab_frame = _frame(b"")
        av_frame = _frame(b"")
    else:
        ab_frame = _frame(ballot_to_bytes(accepted_ballot))
        av_frame = _frame(accepted_value or b"")
    return (
        PROMISE_PREFIX
        + _frame(book_id.encode("utf-8"))
        + _frame(ballot_to_bytes(ballot))
        + ab_frame
        + av_frame
    )


def parse_accepted_statement(stmt: bytes) -> tuple[str, tuple[int, str], bytes]:
    """Inverse of accepted_statement; raises ValueError on malformed input."""
    pos = 0

    def take() -> bytes:
        nonlocal pos
        if pos + 4 > len(stmt):
            raise ValueError("truncated frame")
        n = int.from_bytes(stmt[pos:pos + 4], "big")
        pos += 4
        if pos + n > len(stmt):
            raise ValueError("frame overruns statement")
        out = stmt[pos:pos + n]
        pos += n
        return out

    prefix_len = len(ACCEPTED_PREFIX)
    if stmt[:prefix_len] != ACCEPTED_PREFIX:
        raise ValueError("not an ACCEPTED statement")
    pos = prefix_len

    def take() -> bytes:
        nonlocal pos
        if pos + 4 > len(stmt):
            raise ValueError("truncated frame")
        n = int.from_bytes(stmt[pos:pos + 4], "big")
        pos += 4
        if pos + n > len(stmt):
            raise ValueError("frame overruns statement")
        out = stmt[pos:pos + n]
        pos += n
        return out

    book_id = take().decode("utf-8")
    ballot_blob = take()

    def btake() -> bytes:
        nonlocal bpos
        if bpos + 4 > len(ballot_blob):
            raise ValueError("truncated ballot frame")
        n = int.from_bytes(ballot_blob[bpos:bpos + 4], "big")
        bpos += 4
        if bpos + n > len(ballot_blob):
            raise ValueError("ballot frame overruns")
        out = ballot_blob[bpos:bpos + n]
        bpos += n
        return out

    bpos = 0
    num = int.from_bytes(btake(), "big")
    proposer_id = btake().decode("utf-8")
    if bpos != len(ballot_blob):
        raise ValueError("trailing bytes in ballot")
    value = take()
    if pos != len(stmt):
        raise ValueError("trailing bytes in statement")
    return book_id, (num, proposer_id), value
