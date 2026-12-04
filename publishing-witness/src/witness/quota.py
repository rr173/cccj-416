"""Per-factory durable print-quota ledger and cross-factory transfer service.

Each factory owns one independent directory and one ``QuotaLedger`` that is a
passive network handler (endpoint ``factory-<factory_id>`` in the simulated
:class:`~witness.network.Network`). All state changes are written to
``ledger.json`` via temp-file + fsync + atomic rename, so a restart loses at
most an in-flight RPC, never a committed fact.

Accounting buckets per (factory, book)::

    available         可用份额：可被新印单占用或发起移交
    order_reserved    印单占用：已整单预留、尚未结算释放
    printed_confirmed 已确认实际印数：结算时凭印机持久记录确认
    transit_out       移交中（发出）：已锁定、等待取消/接收的最终结局

The receiver side additionally keeps unresolved incoming transfer records;
their shares are NOT in any balance bucket until the transfer is committed,
and are reported as ``transfer_in_pending``.

Master conservation invariant (asserted by tests)::

    sum over factories of (available + order_reserved +
                          printed_confirmed + transit_out) == cap

for every book. It holds through order reservation, batch printing (the
unconfirmed prints stay inside ``order_reserved``), settlement release and
every transfer outcome, so the same quota can never be used twice.

Transfer race protocol
---------------------
A transfer is one whole sheet of lines moving atomically F_sender -> F_receiver.
The sender's ledger is the escrow decision point:

* ``TRANSFER_NEW`` locks the lines (available -> transit_out) and durably
  records state ``INIT``; the offer is delivered to the receiver as
  ``XFER_OFFER`` (idempotent).
* A receiver acceptance is ``XFER_ACCEPT`` delivered to the SENDER.
* A sender cancellation is ``TRANSFER_CANCEL`` handled by the SENDER.

Both requests are ordinary queued network events targeting the same sender
handler; the simulator delivers them one at a time and each handler transition
is a single atomic state write. The first durable decision wins:
``INIT -> COMMITTED`` (lines leave the sender's buckets entirely; the receiver
credits ``available`` on ``XFER_DECISION``/apply) or ``INIT -> ABORTED``
(transit_out -> available at the sender; the receiver records ABORTED). The
losing request gets the terminal replay/refusal. Every message is idempotent
by transfer id + content hash; lost replies, late duplicates and restarts are
healed by retries and ``reconcile``. A peer that cannot be reached yields
``WAIT`` only -- no timeout ever mutates a decision or refunds anything.
"""

from __future__ import annotations

import json
import os

from .canonical import content_hash, items_hash, normalize_items
from .credential import VerificationError, verify_credential
from .storage import _atomic_write

# Public outcome/status vocabulary for queries.
WAIT = "WAIT"
RECEIVED = "RECEIVED"      # 整单由接收厂获得
RETURNED = "RETURNED"    # 整单退回发出厂
SETTLED = "SETTLED"

# Order lifecycle.
ORDER_RESERVED = "RESERVED"
ORDER_SETTLING = "SETTLING"
ORDER_SETTLED = "SETTLED"

# Raw transfer record states.
T_INIT = "INIT"
T_COMMITTED = "COMMITTED"
T_ABORTED = "ABORTED"
T_OFFERED = "OFFERED"
T_RECEIVED = "RECEIVED"


class ConfigError(ValueError):
    """The quota configuration violates the cap/allocation contract."""


def validate_config(config: dict) -> dict:
    """Validate and canonicalize a quota configuration dict.

    Shape::

        {
          "factories": ["F1", "F2", ...],
          "machines": [{"id": "M1", "factory": "F1"}, ...],
          "books": {
             "<book_id>": {"value_hex": "..", "cap": 100,
                           "shares": {"F1": 50, "F2": 50}}, ...}
        }

    For every book the factory shares must be non-negative integers and sum
    exactly to the cap.
    """
    factories = list(config.get("factories", []))
    if not factories or len(set(factories)) != len(factories):
        raise ConfigError("factories must be a non-empty unique list")
    fset = set(factories)

    machines = list(config.get("machines", []))
    mids: set[str] = set()
    for m in machines:
        mid, fid = m["id"], m["factory"]
        if mid in mids:
            raise ConfigError(f"duplicate machine id {mid}")
        mids.add(mid)
        if fid not in fset:
            raise ConfigError(f"machine {mid} references unknown factory {fid}")

    books_raw = config.get("books", {})
    if not books_raw:
        raise ConfigError("config has no books")
    books: dict[str, dict] = {}
    for book_id, bc in books_raw.items():
        if "value" in bc:
            value = bc["value"]
            value_hex = value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
        else:
            # Canonical form persisted in config.json.
            value_hex = str(bc["value_hex"])
        cap = bc["cap"]
        if isinstance(cap, bool) or not isinstance(cap, int) or cap <= 0:
            raise ConfigError(f"book {book_id}: cap must be a positive int")
        shares_raw = bc.get("shares", {})
        shares: dict[str, int] = {}
        for fid in factories:
            n = shares_raw.get(fid, 0)
            if isinstance(n, bool) or not isinstance(n, int) or n < 0:
                raise ConfigError(
                    f"book {book_id}: share for {fid} must be a non-negative int")
            shares[fid] = n
        extra = set(shares_raw) - fset
        if extra:
            raise ConfigError(f"book {book_id}: shares for unknown factories {extra}")
        total = sum(shares.values())
        if total != cap:
            raise ConfigError(
                f"book {book_id}: initial shares sum to {total} != cap {cap}")
        books[str(book_id)] = {
            "value_hex": value_hex, "cap": cap, "shares": shares}
    return {"factories": factories, "machines": machines, "books": books}


class QuotaLedger:
    """Durable accounting + order/transfer state machine for one factory."""

    ENDPOINT_PREFIX = "factory-"

    def __init__(self, factory_id: str, directory: str,
                 config: dict | None = None,
                 anchors: dict[str, bytes] | None = None):
        self.factory_id = factory_id
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.state_path = os.path.join(directory, "ledger.json")
        self.anchors = anchors or {}
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.state = json.load(f)
            self.factory_id = self.state["factory_id"]
        else:
            if config is None:
                raise ConfigError(
                    "new QuotaLedger requires a validated config")
            self.state = self._initial_state(factory_id, config)
            self._save()

    @classmethod
    def reopen(cls, directory: str,
               anchors: dict[str, bytes] | None = None) -> "QuotaLedger":
        """Re-open a factory ledger from its independent disk directory."""
        with open(os.path.join(directory, "ledger.json"), encoding="utf-8") as f:
            fid = json.load(f)["factory_id"]
        return cls(fid, directory, anchors=anchors)

    def _initial_state(self, fid: str, config: dict) -> dict:
        balances = {}
        for book_id, bc in config["books"].items():
            balances[book_id] = {
                "available": bc["shares"].get(fid, 0),
                "order_reserved": 0,
                "printed_confirmed": 0,
                "transit_out": 0,
            }
        return {
            "factory_id": fid,
            "config": config,
            "balances": balances,
            "credentials": {},
            "orders": {},
            "transfers": {},
            "counters": {"order": 0, "transfer": 0},
        }

    def _save(self) -> None:
        _atomic_write(self.state_path,
                      json.dumps(self.state, sort_keys=True, ensure_ascii=False))

    # -- network handler entry point ---------------------------------------

    def handle_request(self, request: dict) -> dict:
        kind = request.get("kind")
        try:
            handler = self._DISPATCH.get(kind)
            if handler is None:
                return {"ok": False, "code": "UNKNOWN_KIND",
                        "error": f"unknown ledger request {kind!r}"}
            return handler(self, request)
        except ValueError as exc:
            return {"ok": False, "code": "BAD_REQUEST", "error": str(exc)}
        except Exception as exc:  # keep the simulator loop alive
            return {"ok": False, "code": "LEDGER_EXCEPTION",
                    "error": repr(exc)}

    # -- views --------------------------------------------------------------

    def order_view(self, order: dict) -> dict:
        return {
            "order_id": order["order_id"],
            "factory_id": order["factory_id"],
            "machine_id": order.get("machine_id"),
            "items": order["items"],
            "content_hash": order["content_hash"],
            "state": order["state"],
            "settlement": order.get("settlement"),
        }

    def transfer_view(self, t: dict) -> dict:
        if t.get("side") == "sender":
            status = {T_INIT: WAIT, T_COMMITTED: RECEIVED,
                      T_ABORTED: RETURNED}[t["state"]]
        else:
            status = {T_OFFERED: WAIT, T_RECEIVED: RECEIVED,
                      T_ABORTED: RETURNED}[t["state"]]
        return {
            "transfer_id": t["tid"],
            "sender": t["sender"],
            "receiver": t["receiver"],
            "side": t.get("side"),
            "items": t["items"],
            "content_hash": t["content_hash"],
            "local_state": t["state"],
            "status": status,
            "decision": t.get("decision"),
        }

    def factory_view(self) -> dict:
        books: dict[str, dict] = {}
        for book_id, cfg in self.state["config"]["books"].items():
            b = self.state["balances"][book_id]
            incoming_pending = 0
            for t in self.state["transfers"].values():
                if t.get("side") == "receiver" and t["state"] == T_OFFERED:
                    incoming_pending += sum(
                        it["copies"] for it in t["items"]
                        if it["book_id"] == book_id)
            books[book_id] = {
                "summary_hex": cfg["value_hex"],
                "cap": cfg["cap"],
                "initial_share": cfg["shares"].get(self.factory_id, 0),
                "available": b["available"],                       # 可用
                "order_reserved": b["order_reserved"],             # 印单占用
                "printed_confirmed": b["printed_confirmed"],      # 已确认实际印数
                "transfer_out_pending": b["transit_out"],          # 移交中（发出）
                "transfer_in_pending": incoming_pending,           # 移交中（接收待确认）
            }
        return {
            "factory_id": self.factory_id,
            "books": books,
            "orders": [self.order_view(o) for o in
                       sorted(self.state["orders"].values(),
                              key=lambda o: o.get("seq", 0))],
            "transfers": [self.transfer_view(t) for t in
                          sorted(self.state["transfers"].values(),
                                 key=lambda t: t.get("seq", 0))],
        }

    # -- credential installation (offline verification gate) --------------

    def _cred_install(self, req: dict) -> dict:
        book_id = req["book_id"]
        credential = req["credential"]
        cfg = self.state["config"]["books"].get(book_id)
        if cfg is None:
            return {"ok": False, "code": "UNKNOWN_BOOK",
                    "error": f"book {book_id} not in quota config"}
        try:
            verify_credential(
                credential, self.anchors,
                expected_book=book_id,
                expected_value=bytes.fromhex(cfg["value_hex"]))
        except VerificationError as exc:
            return {"ok": False, "code": "CREDENTIAL_INVALID", "error": str(exc)}
        self.state["credentials"][book_id] = credential
        self._save()
        return {"ok": True, "book_id": book_id,
                "signers": sorted(e["witness_id"]
                                  for e in credential.get("entries", []))}

    # -- print orders -------------------------------------------------------

    def _order_put(self, req: dict) -> dict:
        oid = str(req["order_id"])
        items = normalize_items(req.get("items"))
        h = items_hash(items)
        machine_id = req.get("machine_id")

        existing = self.state["orders"].get(oid)
        if existing is not None:
            # Same id + same content is a retry: replay the original order.
            if existing["content_hash"] != h or existing["items"] != items:
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": f"order {oid} already exists with different content",
                        "existing_hash": existing["content_hash"],
                        "request_hash": h}
            return {"ok": True, "replayed": True,
                    "order": self.order_view(existing)}

        if not items:
            return {"ok": False, "code": "BAD_REQUEST", "error": "order has no lines"}

        # Gate 1: every book must carry a valid existing credential binding
        # (book_id, summary) exactly as configured. Verification is offline
        # against the preconfigured witness trust anchors.
        for line in items:
            book_id = line["book_id"]
            cfg = self.state["config"]["books"].get(book_id)
            if cfg is None:
                return {"ok": False, "code": "UNKNOWN_BOOK",
                        "error": f"book {book_id} not in quota config"}
            cred = self.state["credentials"].get(book_id)
            if cred is None:
                return {"ok": False, "code": "CREDENTIAL_MISSING",
                        "error": f"no verified credential installed for {book_id}"}
            try:
                verify_credential(
                    cred, self.anchors, expected_book=book_id,
                    expected_value=bytes.fromhex(cfg["value_hex"]))
            except VerificationError as exc:
                return {"ok": False, "code": "CREDENTIAL_INVALID",
                        "error": f"{book_id}: {exc}"}

        # Gate 2: every line must fit available share. Check ALL lines before
        # mutating anything so the whole order is reserved atomically.
        shortages = []
        for line in items:
            b = self.state["balances"][line["book_id"]]
            if b["available"] < line["copies"]:
                shortages.append({
                    "book_id": line["book_id"],
                    "requested": line["copies"],
                    "available": b["available"]})
        if shortages:
            return {"ok": False, "code": "INSUFFICIENT_QUOTA",
                    "error": "one or more lines exceed available share",
                    "shortages": shortages}

        self.state["counters"]["order"] += 1
        order = {
            "order_id": oid,
            "factory_id": self.factory_id,
            "machine_id": machine_id,
            "items": items,
            "content_hash": h,
            "state": ORDER_RESERVED,
            "settlement": None,
            "seq": self.state["counters"]["order"],
        }
        self.state["orders"][oid] = order
        for line in items:
            b = self.state["balances"][line["book_id"]]
            b["available"] -= line["copies"]
            b["order_reserved"] += line["copies"]
        # One atomic write commits order record + all balance changes.
        self._save()
        return {"ok": True, "replayed": False,
                "order": self.order_view(order)}

    def _order_settle_begin(self, req: dict) -> dict:
        oid = str(req["order_id"])
        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER", "order_id": oid}
        if order["state"] == ORDER_RESERVED:
            # Durably mark settlement in progress: the reserved quota stays
            # locked through restarts until machine confirmation arrives.
            order["state"] = ORDER_SETTLING
            self._save()
        return {"ok": True, "order": self.order_view(order)}

    def _order_settle_apply(self, req: dict) -> dict:
        oid = str(req["order_id"])
        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER", "order_id": oid}

        payload = {
            "printed": req.get("printed", {}),
            "batches": req.get("batches", []),
            "machine_id": req.get("machine_id"),
        }
        ph = content_hash(payload)
        if order["state"] == ORDER_SETTLED:
            # Retry of the settlement application: replay the original result,
            # never apply the balance effects a second time.
            if order["settlement"].get("payload_hash") != ph:
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": "settlement retry carries different machine facts"}
            return {"ok": True, "replayed": True,
                    "order": self.order_view(order)}

        if not req.get("stopped"):
            return {"ok": False, "code": "STOP_NOT_CONFIRMED",
                    "error": "machine has not confirmed the order is stopped"}

        printed_raw = req.get("printed", {})
        printed: dict[str, int] = {}
        for line in order["items"]:
            book_id = line["book_id"]
            p = printed_raw.get(book_id, 0)
            if isinstance(p, bool) or not isinstance(p, int) or p < 0:
                return {"ok": False, "code": "BAD_SETTLEMENT",
                        "error": f"bad printed count for {book_id}: {p!r}"}
            if p > line["copies"]:
                # The machine's own cap should prevent this; defend the ledger.
                return {"ok": False, "code": "SETTLEMENT_OVERPRINT",
                        "error": f"{book_id}: machine reports {p} > order {line['copies']}"}
            printed[book_id] = p

        # Atomic settlement of the whole order: the full reservation leaves
        # order_reserved; confirmed prints become permanent printed facts;
        # the unprinted remainder returns to available.
        released = {}
        for line in order["items"]:
            book_id = line["book_id"]
            c = line["copies"]
            p = printed[book_id]
            u = c - p
            released[book_id] = u
            b = self.state["balances"][book_id]
            b["order_reserved"] -= c
            b["printed_confirmed"] += p
            b["available"] += u

        order["state"] = ORDER_SETTLED
        order["settlement"] = {
            "machine_id": req.get("machine_id") or order.get("machine_id"),
            "stopped_confirmed": True,
            "printed": printed,
            "released": released,
            "batches": req.get("batches", []),
            "payload_hash": ph,
        }
        self._save()
        return {"ok": True, "replayed": False,
                "order": self.order_view(order)}

    # -- transfers (sender side) -------------------------------------------

    def _transfer_new(self, req: dict) -> dict:
        tid = str(req["transfer_id"])
        receiver = str(req["to_factory"])
        items = normalize_items(req.get("items"))
        h = items_hash(items)

        existing = self.state["transfers"].get(tid)
        if existing is not None:
            if (existing["content_hash"] != h
                    or existing["receiver"] != receiver
                    or existing["sender"] != self.factory_id):
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": f"transfer {tid} already exists with different content",
                        "existing_hash": existing["content_hash"],
                        "request_hash": h}
            return {"ok": True, "replayed": True,
                    "transfer": self.transfer_view(existing)}

        if receiver == self.factory_id:
            return {"ok": False, "code": "BAD_REQUEST",
                    "error": "transfer must go to a different factory"}
        if receiver not in self.state["config"]["factories"]:
            return {"ok": False, "code": "UNKNOWN_FACTORY",
                    "error": f"unknown receiver {receiver}"}
        shortages = []
        for line in items:
            cfg = self.state["config"]["books"].get(line["book_id"])
            if cfg is None:
                return {"ok": False, "code": "UNKNOWN_BOOK",
                        "error": f"book {line['book_id']} not in config"}
            b = self.state["balances"][line["book_id"]]
            if b["available"] < line["copies"]:
                shortages.append({"book_id": line["book_id"],
                                  "requested": line["copies"],
                                  "available": b["available"]})
        if shortages:
            return {"ok": False, "code": "INSUFFICIENT_QUOTA",
                    "error": "transfer lines exceed available share",
                    "shortages": shortages}

        self.state["counters"]["transfer"] += 1
        t = {
            "tid": tid,
            "sender": self.factory_id,
            "receiver": receiver,
            "side": "sender",
            "items": items,
            "content_hash": h,
            "state": T_INIT,
            "decision": None,
            "seq": self.state["counters"]["transfer"],
        }
        self.state["transfers"][tid] = t
        for line in items:
            b = self.state["balances"][line["book_id"]]
            b["available"] -= line["copies"]
            b["transit_out"] += line["copies"]
        self._save()
        return {"ok": True, "replayed": False,
                "transfer": self.transfer_view(t)}

    def _transfer_cancel(self, req: dict) -> dict:
        """Sender's durable cancellation decision (race point at the sender)."""
        tid = str(req["transfer_id"])
        t = self.state["transfers"].get(tid)
        if t is None or t.get("side") != "sender":
            return {"ok": False, "code": "UNKNOWN_TRANSFER", "transfer_id": tid}

        if t["state"] == T_COMMITTED:
            # A concurrent accept won the durable decision first.
            return {"ok": True, "replayed": True, "outcome": T_COMMITTED,
                    "transfer": self.transfer_view(t)}
        if t["state"] == T_ABORTED:
            return {"ok": True, "replayed": True, "outcome": T_ABORTED,
                    "transfer": self.transfer_view(t)}

        t["state"] = T_ABORTED
        t["decision"] = {"outcome": T_ABORTED, "reason": "cancelled by sender"}
        for line in t["items"]:
            b = self.state["balances"][line["book_id"]]
            b["transit_out"] -= line["copies"]
            b["available"] += line["copies"]
        self._save()
        return {"ok": True, "replayed": False, "outcome": T_ABORTED,
                "transfer": self.transfer_view(t)}

    def _xfer_accept(self, req: dict) -> dict:
        """Receiver's acceptance request, serialized at the SENDER ledger."""
        tid = str(req["transfer_id"])
        t = self.state["transfers"].get(tid)
        if t is None or t.get("side") != "sender":
            return {"ok": False, "code": "UNKNOWN_TRANSFER", "transfer_id": tid}
        if req.get("content_hash") and req["content_hash"] != t["content_hash"]:
            return {"ok": False, "code": "CONTENT_MISMATCH",
                    "error": "accept carries a different transfer content hash"}

        if t["state"] == T_COMMITTED:
            return {"ok": True, "replayed": True, "outcome": T_COMMITTED,
                    "transfer": self.transfer_view(t)}
        if t["state"] == T_ABORTED:
            return {"ok": False, "code": "CANCELLED", "outcome": T_ABORTED,
                    "error": "transfer was cancelled before acceptance",
                    "transfer": self.transfer_view(t)}

        # First durable decision in the cancel/accept race: commit.
        t["state"] = T_COMMITTED
        t["decision"] = {"outcome": T_COMMITTED,
                        "reason": "accepted by receiver"}
        # The locked lines leave the sender's ownership permanently.
        for line in t["items"]:
            self.state["balances"][line["book_id"]]["transit_out"] -= line["copies"]
        self._save()
        return {"ok": True, "replayed": False, "outcome": T_COMMITTED,
                "transfer": self.transfer_view(t)}

    # -- transfers (receiver side) ----------------------------------------

    def _xfer_offer(self, req: dict) -> dict:
        tid = str(req["transfer_id"])
        sender = str(req["sender"])
        items = normalize_items(req.get("items"))
        h = items_hash(items)
        if req.get("content_hash") and req["content_hash"] != h:
            return {"ok": False, "code": "CONTENT_MISMATCH",
                    "error": "offer content hash does not match its items"}

        existing = self.state["transfers"].get(tid)
        if existing is not None:
            if (existing["content_hash"] != h or existing["sender"] != sender):
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": f"transfer {tid} offer differs from known record"}
            return {"ok": True, "replayed": True,
                    "transfer": self.transfer_view(existing)}

        t = {
            "tid": tid,
            "sender": sender,
            "receiver": self.factory_id,
            "side": "receiver",
            "items": items,
            "content_hash": h,
            "state": T_OFFERED,
            "decision": None,
            "seq": len(self.state["transfers"]) + 1,
        }
        self.state["transfers"][tid] = t
        self._save()
        return {"ok": True, "replayed": False,
                "transfer": self.transfer_view(t)}

    def _apply_receiver_decision(self, t: dict, outcome: str) -> dict:
        if outcome == T_COMMITTED:
            if t["state"] == T_RECEIVED:
                return {"ok": True, "replayed": True,
                        "transfer": self.transfer_view(t)}
            if t["state"] == T_ABORTED:
                return {"ok": False, "code": "ALREADY_ABORTED",
                        "transfer": self.transfer_view(t)}
            t["state"] = T_RECEIVED
            t["decision"] = {"outcome": T_COMMITTED}
            # Whole sheet is credited atomically; only now is it usable.
            for line in t["items"]:
                b = self.state["balances"].setdefault(
                    line["book_id"],
                    {"available": 0, "order_reserved": 0,
                     "printed_confirmed": 0, "transit_out": 0})
                b["available"] += line["copies"]
            self._save()
            return {"ok": True, "replayed": False,
                    "transfer": self.transfer_view(t)}

        if outcome == T_ABORTED:
            if t["state"] == T_ABORTED:
                return {"ok": True, "replayed": True,
                        "transfer": self.transfer_view(t)}
            if t["state"] == T_RECEIVED:
                return {"ok": False, "code": "ALREADY_RECEIVED",
                        "transfer": self.transfer_view(t)}
            t["state"] = T_ABORTED
            t["decision"] = {"outcome": T_ABORTED}
            self._save()
            return {"ok": True, "replayed": False,
                    "transfer": self.transfer_view(t)}

        return {"ok": False, "code": "BAD_DECISION", "outcome": outcome}

    def _xfer_decision(self, req: dict) -> dict:
        """Peer push of the sender's terminal decision (recovery propagation)."""
        tid = str(req["transfer_id"])
        outcome = str(req["outcome"])
        items = normalize_items(req.get("items")) if req.get("items") else None
        h = req.get("content_hash")
        t = self.state["transfers"].get(tid)
        if t is None:
            if items is None:
                return {"ok": False, "code": "UNKNOWN_TRANSFER",
                        "transfer_id": tid}
            h = h or items_hash(items)
            t = {
                "tid": tid, "sender": str(req.get("sender", "?")),
                "receiver": self.factory_id, "side": "receiver",
                "items": items, "content_hash": h,
                "state": T_OFFERED, "decision": None,
                "seq": len(self.state["transfers"]) + 1,
            }
            self.state["transfers"][tid] = t
        else:
            if t.get("side") != "receiver":
                return {"ok": False, "code": "NOT_RECEIVER",
                        "error": "decision sent to the sender-side ledger"}
            if items is not None and (t["items"] != items
                                      or (h and t["content_hash"] != h)):
                return {"ok": False, "code": "CONTENT_MISMATCH"}
        return self._apply_receiver_decision(t, outcome)

    def _apply_local_receiver(self, req: dict, outcome: str) -> dict:
        tid = str(req["transfer_id"])
        t = self.state["transfers"].get(tid)
        if t is None:
            # Defensive upsert (e.g. local apply after an accept whose offer
            # record was lost with the network): the payload carries content.
            items = normalize_items(req.get("items"))
            t = {
                "tid": tid, "sender": str(req.get("sender", "?")),
                "receiver": self.factory_id, "side": "receiver",
                "items": items, "content_hash": items_hash(items),
                "state": T_OFFERED, "decision": None,
                "seq": len(self.state["transfers"]) + 1,
            }
            self.state["transfers"][tid] = t
        if t.get("side") != "receiver":
            return {"ok": False, "code": "NOT_RECEIVER"}
        return self._apply_receiver_decision(t, outcome)

    def _xfer_query(self, req: dict) -> dict:
        tid = str(req["transfer_id"])
        t = self.state["transfers"].get(tid)
        if t is None:
            return {"ok": False, "code": "UNKNOWN_TRANSFER",
                    "transfer_id": tid}
        return {"ok": True, "transfer": self.transfer_view(t)}

    def _query_factory(self, _req: dict) -> dict:
        return {"ok": True, "factory": self.factory_view()}

    def _query_order(self, req: dict) -> dict:
        oid = str(req["order_id"])
        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER", "order_id": oid}
        return {"ok": True, "order": self.order_view(order)}

    def _query_transfer(self, req: dict) -> dict:
        tid = str(req["transfer_id"])
        t = self.state["transfers"].get(tid)
        if t is None:
            return {"ok": False, "code": "UNKNOWN_TRANSFER", "transfer_id": tid}
        return {"ok": True, "transfer": self.transfer_view(t)}

    _DISPATCH = {
        "CRED_INSTALL": _cred_install,
        "ORDER_PUT": _order_put,
        "ORDER_SETTLE_BEGIN": _order_settle_begin,
        "ORDER_SETTLE_APPLY": _order_settle_apply,
        "TRANSFER_NEW": _transfer_new,
        "TRANSFER_CANCEL": _transfer_cancel,
        "XFER_OFFER": _xfer_offer,
        "XFER_ACCEPT": _xfer_accept,
        "XFER_DECISION": _xfer_decision,
        "TRANSFER_APPLY_COMMIT": lambda self, req:
            self._apply_local_receiver(req, T_COMMITTED),
        "TRANSFER_APPLY_ABORT": lambda self, req:
            self._apply_local_receiver(req, T_ABORTED),
        "XFER_QUERY": _xfer_query,
        "QUERY_FACTORY": _query_factory,
        "QUERY_ORDER": _query_order,
        "QUERY_TRANSFER": _query_transfer,
    }
