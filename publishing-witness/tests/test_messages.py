"""Unit tests for canonical message encoding and ballot ordering."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from witness import messages as msg

failures = 0


def expect(name, cond):
    global failures
    print(f"[{'PASS' if cond else 'FAIL'}] {name}")
    failures += not cond


# ACCEPTED statement round trips for edge-case contents.
cases = [
    ("1", (1, "a"), b""),
    ("100", (42, "issuer-区域-9"), bytes(range(256))),
    ("978-0-13-468599-1", (2**64 - 1, "z"), b"unicode \xe2\x9c\x93 summary"),
]
for book, ballot, value in cases:
    stmt = msg.accepted_statement(book, ballot, value)
    b2, bal2, val2 = msg.parse_accepted_statement(stmt)
    expect(f"accepted round trip {book!r}",
           (b2, bal2, val2) == (book, ballot, value))

# PROMISE with and without a carried value.
p1 = msg.promise_statement("7", (3, "p"), (2, "q"), b"old")
expect("promise encodes without error", len(p1) > 0)
p2 = msg.promise_statement("7", (3, "p"), None, None)
expect("empty promise encodes without error", len(p2) > 0 and p2 != p1)

# Ballot lexicographic ordering, including same-number different proposer.
expect("ballot number dominates",
       msg.ballot_compare((2, "z"), (1, "a")) == 1)
expect("ballot tie broken by proposer id",
       msg.ballot_compare((5, "a"), (5, "b")) == -1)
expect("equal ballots compare equal",
       msg.ballot_compare((5, "a"), (5, "a")) == 0)

# Malformed statements are rejected rather than mis-parsed.
for bad in [b"", b"NOTACCEPTED-v1", stmt[:-1], stmt + b"\x00"]:
    try:
        msg.parse_accepted_statement(bad)
        expect(f"malformed rejected ({bad[:8]!r})", False)
    except ValueError:
        expect(f"malformed rejected ({bad[:8]!r})", True)

# Distinct (book, value) pairs always produce distinct signed payloads.
s1 = msg.accepted_statement("1", (1, "a"), b"X")
s2 = msg.accepted_statement("1", (1, "a"), b"Y")
s3 = msg.accepted_statement("2", (1, "a"), b"X")
expect("different values -> different statements", s1 != s2)
expect("different books -> different statements", s1 != s3)

print("ALL PASS" if failures == 0 else f"{failures} FAILURE(S)")
raise SystemExit(1 if failures else 0)
