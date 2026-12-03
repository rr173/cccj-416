"""Publisher / issuer: the Paxos proposer and the editor-facing client.

Responsibilities mapped to the problem statement:

  * bootstrap() learns the cluster state from any reachable witnesses:
    the next ballot number (so a new issuer never reuses a ballot of an old
    one that is still alive) and the next book sequence (history continues).
  * issue(book, value) runs Paxos rounds until either a quorum accepts or no
    quorum is reachable. Paxos itself makes retries idempotent: if the book
    was already decided the proposer is forced to adopt that value.
  * retry(book, wanted) implements the editor contract: either the already
    published summary (and its credential) comes back, or a verifiable
    CONFLICT credential showing the book now belongs to another summary.
  * recover_pending() finishes every half-finished proposal found on the
    witnesses once two of them are reachable again, and publishes one
    verifiable result per book.
  * Every assembled credential is durably written to the issuer desk before
    being handed out. A crash before that write is harmless: the credential
    can be reconstructed from witness disks via REPLAY.
"""

from __future__ import annotations

import json
import os

from . import messages as msg
from .credential import (
    build_credential,
    verify_credential,
    VerificationError,
)
from .node import QUORUM_SIZE
from .storage import _atomic_write

ISSUED = "ISSUED"
CONFLICT = "CONFLICT"
UNAVAILABLE = "UNAVAILABLE"


class IssueResult:
    def __init__(self, status: str, book_id: str, value: bytes | None,
                 credential: dict | None = None,
                 existing_value: bytes | None = None):
        self.status = status
        self.book_id = book_id
        self.value = value
        self.credential = credential
        self.existing_value = existing_value

    def __repr__(self) -> str:
        v = self.value.hex()[:12] if self.value is not None else None
        ev = self.existing_value.hex()[:12] if self.existing_value else None
        return (f"IssueResult({self.status}, book={self.book_id!r}, "
                f"value={v}, existing={ev})")


class Publisher:
    def __init__(self, publisher_id: str, network, witness_names: list[str],
                 desk_dir: str, max_attempts: int = 8):
        self.publisher_id = publisher_id
        self.net = network
        self.witness_names = list(witness_names)
        self.desk_dir = desk_dir
        os.makedirs(os.path.join(desk_dir, "credentials"), exist_ok=True)
        self.state_path = os.path.join(desk_dir, "desk.json")
        self.max_attempts = max_attempts
        self.net.register_client(publisher_id)
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.state = json.load(f)
        else:
            self.state = {"ballot_counter": 1, "next_book": 1, "issued": {}}
            self._save_state()

    # -- desk persistence ---------------------------------------------------

    def _save_state(self) -> None:
        _atomic_write(self.state_path, json.dumps(self.state, sort_keys=True))

    def _persist_credential(self, book_id: str, value: bytes,
                            credential: dict) -> None:
        path = os.path.join(self.desk_dir, "credentials", book_id + ".json")
        _atomic_write(path, json.dumps(credential, sort_keys=True))
        self.state["issued"][book_id] = {
            "value_hex": value.hex(),
            "credential": credential,
        }
        if book_id.isdigit():
            self.state["next_book"] = max(
                self.state["next_book"], int(book_id) + 1)
        self._save_state()

    def _next_ballot(self) -> tuple[int, str]:
        b = (self.state["ballot_counter"], self.publisher_id)
        self.state["ballot_counter"] += 1
        self._save_state()
        return b

    # -- RPC helpers --------------------------------------------------------

    def _rpc(self, witness: str, request: dict) -> dict | None:
        return self.net.rpc(self.publisher_id, witness, request)

    def _statuses(self) -> list[dict]:
        out = []
        for w in self.witness_names:
            r = self._rpc(w, {"kind": "STATUS"})
            if r and r.get("ok"):
                out.append(r)
        return out

    # -- bootstrap / takeover ----------------------------------------------

    def bootstrap(self) -> dict:
        """Join a running cluster. Continues ballot numbers and book history."""
        statuses = self._statuses()
        if not statuses:
            return {"reachable": 0, "continued": False}
        max_ballot_num = 0
        known_books: set[str] = set()
        for st in statuses:
            hb = st.get("highest_ballot_seen")
            if hb:
                max_ballot_num = max(max_ballot_num, hb[0])
            known_books.update(st.get("books", []))
        # Strictly higher than any ballot any live or dead witness has seen,
        # so this issuer cannot clash with the old issuer's ballots.
        self.state["ballot_counter"] = max(
            self.state["ballot_counter"], max_ballot_num + 1)
        numeric = [int(b) for b in known_books if b.isdigit()]
        if numeric:
            self.state["next_book"] = max(
                self.state.get("next_book", 1), max(numeric) + 1)
        self._save_state()
        return {"reachable": len(statuses),
                "ballot_counter": self.state["ballot_counter"],
                "next_book": self.state["next_book"],
                "known_books": sorted(known_books),
                "continued": True}

    def next_book_id(self) -> str:
        bid = str(self.state["next_book"])
        self.state["next_book"] += 1
        self._save_state()
        return bid

    # -- read-only credential reconstruction (REPLAY) ----------------------

    def collect_replay_credential(self, book_id: str) -> dict | None:
        responses = []
        for w in self.witness_names:
            r = self._rpc(w, {"kind": "REPLAY", "book_id": book_id})
            if r and r.get("ok") and r.get("accepted"):
                responses.append(r)
        if not responses:
            return None
        # Every replay for this book carries the same decided value once a
        # decision exists; before decision the values may differ, so group by
        # value and only return a quorum-backed one.
        by_value: dict[str, list[dict]] = {}
        for r in responses:
            by_value.setdefault(r["value_hex"], []).append(r)
        for value_hex, rs in by_value.items():
            cred = build_credential(book_id, bytes.fromhex(value_hex), rs)
            if len(cred["entries"]) >= QUORUM_SIZE:
                return cred
        return None

    def _local_credential(self, book_id: str) -> dict | None:
        rec = self.state["issued"].get(book_id)
        return rec["credential"] if rec else None

    # -- one Paxos round ----------------------------------------------------

    def _paxos_round(self, book_id: str, wanted_value: bytes,
                    ballot: tuple[int, str],
                    trust_anchors: dict[str, bytes]):
        """Returns (chosen_value, credential) | "nack" | None(unreachable)."""
        # Phase 1: prepare.
        promises: list[dict] = []
        for w in self.witness_names:
            r = self._rpc(w, {"kind": "PREPARE", "book_id": book_id,
                              "ballot": list(ballot)})
            if r is None:
                continue
            if not r.get("ok"):
                return "nack"
            promises.append(r)
        if len(promises) < QUORUM_SIZE:
            return None

        # Paxos value rule: adopt the value attached to the highest accepted
        # ballot reported in the quorum; only propose our own value if nobody
        # in the quorum has accepted anything.
        accepted = [
            (tuple(r["accepted_ballot"]),
             bytes.fromhex(r["accepted_value_hex"]))
            for r in promises if r.get("accepted_ballot") is not None
        ]
        if accepted:
            _, chosen_value = max(accepted, key=lambda t: t[0])
        else:
            chosen_value = wanted_value

        # Phase 2: accept.
        accepts: list[dict] = []
        for w in self.witness_names:
            r = self._rpc(w, {"kind": "ACCEPT", "book_id": book_id,
                              "ballot": list(ballot),
                              "value_hex": chosen_value.hex()})
            if r is None:
                continue
            if not r.get("ok"):
                return "nack"
            accepts.append(r)
        credential = build_credential(book_id, chosen_value, accepts)
        try:
            verify_credential(credential, trust_anchors, book_id, chosen_value)
        except VerificationError:
            # Quorum did not materialise; caller may retry with a fresh ballot.
            return None
        return chosen_value, credential

    # -- public API ---------------------------------------------------------

    def issue(self, book_id: str, value: bytes,
              trust_anchors: dict[str, bytes]) -> IssueResult:
        # Retry fast path 1: credential already on this desk.
        local = self._local_credential(book_id)
        if local is not None:
            existing = bytes.fromhex(local["value_hex"])
            return self._result_for(book_id, value, existing, local)

        # Retry fast path 2: reconstruct a decided credential from witnesses.
        replayed = self.collect_replay_credential(book_id)
        if replayed is not None:
            existing = bytes.fromhex(replayed["value_hex"])
            verify_credential(replayed, trust_anchors, book_id, existing)
            self._persist_credential(book_id, existing, replayed)
            return self._result_for(book_id, value, existing, replayed)

        # No decision known to us: drive Paxos.
        for _ in range(self.max_attempts):
            ballot = self._next_ballot()
            outcome = self._paxos_round(book_id, value, ballot, trust_anchors)
            if outcome == "nack":
                continue  # someone else has a higher ballot; bump and retry
            if outcome is None:
                break  # quorum unreachable right now
            chosen_value, credential = outcome
            self._persist_credential(book_id, chosen_value, credential)
            return self._result_for(book_id, value, chosen_value, credential)

        # Final attempt: the decision may have completed between rounds.
        replayed = self.collect_replay_credential(book_id)
        if replayed is not None:
            existing = bytes.fromhex(replayed["value_hex"])
            verify_credential(replayed, trust_anchors, book_id, existing)
            self._persist_credential(book_id, existing, replayed)
            return self._result_for(book_id, value, existing, replayed)
        return IssueResult(UNAVAILABLE, book_id, None)

    @staticmethod
    def _result_for(book_id: str, wanted: bytes, existing: bytes,
                    credential: dict) -> IssueResult:
        if existing == wanted:
            return IssueResult(ISSUED, book_id, existing, credential)
        return IssueResult(CONFLICT, book_id, existing, credential,
                           existing_value=existing)

    def retry(self, book_id: str, wanted_value: bytes,
              trust_anchors: dict[str, bytes]) -> IssueResult:
        """Editor retry: same contract as issue(), kept explicit in the API."""
        return self.issue(book_id, wanted_value, trust_anchors)

    # -- recovery of half-finished proposals -------------------------------

    def recover_pending(self, trust_anchors: dict[str, bytes]) -> list[IssueResult]:
        """Finish every half-finished proposal once a quorum is reachable.

        Only books with a durable ACCEPT on at least one reachable witness
        are touched: a book that merely got a PREPARE promise has no value to
        preserve. The Paxos value rule then adopts the old proposer's
        accepted value, so the half proposal is completed rather than
        overwritten, and one verifiable result is published per book.
        """
        known: set[str] = set()
        for st in self._statuses():
            known.update(st.get("books", []))
        results: list[IssueResult] = []
        for book_id in sorted(known):
            if book_id in self.state["issued"]:
                continue
            accepted_somewhere = False
            for w in self.witness_names:
                r = self._rpc(w, {"kind": "REPLAY", "book_id": book_id})
                if r and r.get("ok") and r.get("accepted"):
                    accepted_somewhere = True
                    break
            if not accepted_somewhere:
                continue
            # Empty wanted value: the value rule adopts the accepted one.
            res = self.issue(book_id, b"", trust_anchors)
            if res.credential is not None:
                decided = res.value or res.existing_value
                results.append(IssueResult(
                    ISSUED, book_id, decided, res.credential))
        return results
