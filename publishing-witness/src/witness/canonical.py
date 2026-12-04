"""Canonical encoding and content identity for the quota subsystem.

Every idempotent operation (print order, machine batch, transfer sheet) is
identified by a caller-chosen id plus a hash of its *content*. Retrying the
same id with the same content replays the original effect/result; the same id
with different content is rejected. IDs are namespaced by the originating
factory/machine (e.g. ``F1-PO-0001``), so independent factories never collide.
"""

from __future__ import annotations

import hashlib
import json


def canonical_bytes(obj) -> bytes:
    """Deterministic JSON byte string (sorted keys, no whitespace ambiguity)."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def content_hash(obj) -> str:
    """SHA-256 hex of the canonical encoding."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def normalize_items(items) -> list[dict]:
    """Normalize a line list to sorted ``[{"book_id": str, "copies": int}]``.

    Accepts ``{book: copies}``, ``[{"book_id": b, "copies": n}]`` or
    ``[[book, n], ...]``. Duplicate book lines are merged. Every copy count
    must be a positive integer (``bool`` is rejected because ``bool`` is an
    ``int`` subclass).
    """
    raw: list[tuple[str, int]] = []
    if isinstance(items, dict):
        iterator = items.items()
        for book, copies in iterator:
            raw.append((str(book), copies))
    elif isinstance(items, (list, tuple)):
        for it in items:
            if isinstance(it, dict):
                raw.append((str(it["book_id"]), it["copies"]))
            elif isinstance(it, (list, tuple)) and len(it) == 2:
                raw.append((str(it[0]), it[1]))
            else:
                raise ValueError(f"bad item line: {it!r}")
    else:
        raise ValueError("items must be a dict or a list")

    merged: dict[str, int] = {}
    for book, copies in raw:
        if isinstance(copies, bool) or not isinstance(copies, int):
            raise ValueError(f"copies for {book} must be an integer")
        if copies <= 0:
            raise ValueError(f"copies for {book} must be a positive integer")
        merged[book] = merged.get(book, 0) + copies
    return [{"book_id": book, "copies": merged[book]}
            for book in sorted(merged)]


def items_hash(items) -> str:
    return content_hash({"items": normalize_items(items)})
