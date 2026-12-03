"""Witness node: an independent Paxos acceptor with its own disk and Ed25519 key.

Protocol per book instance (classic Paxos over 3 acceptors, quorum 2):

  PREPARE(book, ballot)
      Persist promise iff ballot is the highest seen. Return a signed
      PROMISE carrying any previously accepted (ballot, value). A stale
      ballot gets a NACK naming the higher ballot.

  ACCEPT(book, ballot, value)
      Accept iff no higher ballot was promised; persist then return a
      signed ACCEPTED statement. Stale ballots get a NACK.

  REPLAY(book)
      Read-only. If the instance has an accepted value, return a fresh
      ACCEPTED signature so a proposer can assemble a credential even after
      the original accept responses were lost. Never changes state.

  STATUS()
      Read-only bootstrap view: highest ballot seen and all known books.

The node is transport agnostic: handle_request(dict) -> dict. The network
simulator (or a real RPC layer) just delivers these dictionaries. A witness
that is permanently offline simply never receives requests; its disk stays.
"""

from __future__ import annotations

from . import ed25519 as ed
from . import messages as msg
from .storage import WitnessStore

QUORUM_SIZE = 2


class Witness:
    def __init__(self, witness_id: str, directory: str,
                 secret_key: bytes | None = None):
        self.witness_id = witness_id
        self.store = WitnessStore(directory)
        if secret_key is None:
            secret_key, public_key = ed.generate_key()
            self.store.meta["witness_id"] = witness_id
            self.store.meta["public_key_hex"] = public_key.hex()
            self.store.meta["secret_key_hex"] = secret_key.hex()
            from .storage import _atomic_write
            import json
            _atomic_write(self.store.meta_path, json.dumps(self.store.meta))
        else:
            public_key = ed.public_from_secret(secret_key)
        self.secret_key = secret_key
        self.public_key = public_key

    @classmethod
    def reopen(cls, directory: str) -> "Witness":
        """Re-open a witness from its existing on-disk directory."""
        store = WitnessStore(directory)
        wid = store.meta["witness_id"]
        sk = bytes.fromhex(store.meta["secret_key_hex"])
        return cls(wid, directory, secret_key=sk)

    def _nack(self, higher: tuple[int, str] | None) -> dict:
        return {
            "ok": False,
            "witness_id": self.witness_id,
            "higher_ballot": list(higher) if higher else None,
        }

    def handle_request(self, request: dict) -> dict:
        kind = request["kind"]
        if kind == "PREPARE":
            return self._prepare(request)
        if kind == "ACCEPT":
            return self._accept(request)
        if kind == "REPLAY":
            return self._replay(request)
        if kind == "STATUS":
            return self._status()
        return {"ok": False, "error": f"unknown request kind {kind}"}

    # -- Paxos phase 1 ------------------------------------------------------

    def _prepare(self, request: dict) -> dict:
        book = request["book_id"]
        ballot = tuple(request["ballot"])

        # Paxos promises are PER INSTANCE: a high ballot on one book must not
        # block a brand-new instance for a different book. The global high
        # water mark is updated only for observability / issuer bootstrap.
        state = self.store.get_instance(book)
        promised = tuple(state["promised"]) if state and state.get("promised") else None
        if promised is not None and ballot <= promised:
            return self._nack(promised)

        # Persist the promise before answering (crash-recovery safety).
        self.store.set_highest_ballot_seen(ballot)
        state = self.store.update_promise(book, ballot)
        acc_b = WitnessStore.accepted_ballot(state)
        acc_v = WitnessStore.accepted_value(state)
        stmt = msg.promise_statement(book, ballot, acc_b, acc_v)
        sig = ed.sign(self.secret_key, stmt)
        return {
            "ok": True,
            "witness_id": self.witness_id,
            "book_id": book,
            "ballot": list(ballot),
            "accepted_ballot": list(acc_b) if acc_b else None,
            "accepted_value_hex": acc_v.hex() if acc_v is not None else None,
            "promise_statement_hex": stmt.hex(),
            "signature_hex": sig.hex(),
        }

    # -- Paxos phase 2 ------------------------------------------------------

    def _accept(self, request: dict) -> dict:
        book = request["book_id"]
        ballot = tuple(request["ballot"])
        value = bytes.fromhex(request["value_hex"])

        state = self.store.get_instance(book)
        if state is None:
            # No prepare ever reached this witness for this book; accepting
            # now would violate the promise invariant.
            return self._nack(None)
        promised = tuple(state["promised"]) if state.get("promised") else None
        if promised is not None and ballot < promised:
            return self._nack(promised)

        # Durable accept before responding: the signature is a promise that
        # this fact is on disk.
        self.store.set_highest_ballot_seen(ballot)
        self.store.update_accept(book, ballot, value)
        stmt = msg.accepted_statement(book, ballot, value)
        sig = ed.sign(self.secret_key, stmt)
        return {
            "ok": True,
            "witness_id": self.witness_id,
            "book_id": book,
            "ballot": list(ballot),
            "value_hex": value.hex(),
            "accepted_statement_hex": stmt.hex(),
            "signature_hex": sig.hex(),
        }

    def _replay(self, request: dict) -> dict:
        book = request["book_id"]
        state = self.store.get_instance(book)
        if state is None or state.get("accepted_ballot") is None:
            return {"ok": True, "witness_id": self.witness_id,
                    "book_id": book, "accepted": False}
        ballot = WitnessStore.accepted_ballot(state)
        value = WitnessStore.accepted_value(state)
        stmt = msg.accepted_statement(book, ballot, value)
        sig = ed.sign(self.secret_key, stmt)
        return {
            "ok": True,
            "witness_id": self.witness_id,
            "book_id": book,
            "accepted": True,
            "ballot": list(ballot),
            "value_hex": value.hex(),
            "accepted_statement_hex": stmt.hex(),
            "signature_hex": sig.hex(),
        }

    def _status(self) -> dict:
        high = self.store.highest_ballot_seen()
        return {
            "ok": True,
            "witness_id": self.witness_id,
            "public_key_hex": self.public_key.hex(),
            "highest_ballot_seen": list(high) if high else None,
            "books": self.store.list_books(),
        }
