"""Durable, independent disk storage for one witness node.

Each witness owns its own directory. Every state change is written to a
temporary file, fsynced, and atomically renamed over the old file. This
models real journaled persistence: a crash loses at most the operation that
was in flight, never corrupts previously accepted state.

Layout under <dir>/:
  witness.json          identity (witness id, key pair, high-water marks)
  instances/<book>.json one Paxos instance per book number
"""

from __future__ import annotations

import json
import os


def _atomic_write(path: str, payload: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    # fsync the directory so the rename itself survives a crash.
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class WitnessStore:
    def __init__(self, directory: str):
        self.dir = directory
        self.inst_dir = os.path.join(directory, "instances")
        os.makedirs(self.inst_dir, exist_ok=True)
        self.meta_path = os.path.join(directory, "witness.json")
        if os.path.exists(self.meta_path):
            with open(self.meta_path, encoding="utf-8") as f:
                self.meta = json.load(f)
        else:
            self.meta = {"highest_ballot_seen": None}
            _atomic_write(self.meta_path, json.dumps(self.meta))

    # -- global high-water mark (defence against stale proposers) ----------

    def highest_ballot_seen(self) -> tuple[int, str] | None:
        b = self.meta.get("highest_ballot_seen")
        return tuple(b) if b is not None else None

    def set_highest_ballot_seen(self, ballot: tuple[int, str]) -> None:
        cur = self.highest_ballot_seen()
        if cur is None or ballot > cur:
            self.meta["highest_ballot_seen"] = list(ballot)
            _atomic_write(self.meta_path, json.dumps(self.meta))

    # -- per-instance Paxos state ------------------------------------------

    def _path(self, book_id: str) -> str:
        safe = book_id.replace("/", "_").replace(os.sep, "_")
        return os.path.join(self.inst_dir, safe + ".json")

    def get_instance(self, book_id: str) -> dict | None:
        path = self._path(book_id)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def list_books(self) -> list[str]:
        out = []
        for name in os.listdir(self.inst_dir):
            if name.endswith(".json"):
                out.append(name[:-5])
        return sorted(out)

    def save_instance(self, book_id: str, state: dict) -> None:
        # JSON has no tuples; ballots are stored as [num, proposer_id].
        _atomic_write(self._path(book_id), json.dumps(state, sort_keys=True))

    def update_promise(self, book_id: str, ballot: tuple[int, str]) -> dict:
        """Record that we promised ballot. Creates the instance if new."""
        state = self.get_instance(book_id) or {
            "book_id": book_id,
            "promised": None,
            "accepted_ballot": None,
            "accepted_value_hex": None,
        }
        cur = tuple(state["promised"]) if state["promised"] is not None else None
        if cur is None or ballot > cur:
            state["promised"] = list(ballot)
            self.save_instance(book_id, state)
        return state

    def update_accept(self, book_id: str,
                      ballot: tuple[int, str], value: bytes) -> dict:
        state = self.get_instance(book_id)
        if state is None:
            raise KeyError(f"unknown instance {book_id} (prepare must run first)")
        state["promised"] = list(ballot)
        state["accepted_ballot"] = list(ballot)
        state["accepted_value_hex"] = value.hex()
        self.save_instance(book_id, state)
        return state

    @staticmethod
    def accepted_value(state: dict) -> bytes | None:
        hx = state.get("accepted_value_hex")
        return bytes.fromhex(hx) if hx is not None else None

    @staticmethod
    def accepted_ballot(state: dict) -> tuple[int, str] | None:
        b = state.get("accepted_ballot")
        return tuple(b) if b is not None else None
