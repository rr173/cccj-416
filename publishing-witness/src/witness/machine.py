"""Simulated print machine with its own independent durable record.

The machine is a passive network handler (endpoint ``machine-<machine_id>``)
with its own directory and ``machine.json``. It models the physical print
floor in the only way the brief allows: everything is simulated, but the
failure semantics are real:

* An order plan (book lines and allowed copies) is durably registered before
  batches are accepted (``MACHINE_START_ORDER``), idempotently.
* Each batch has a unique batch id and one or more lines. A batch is recorded
  to disk BEFORE its receipt is returned, so a lost receipt never loses the
  printed fact: retrying the same batch id with the same content replays the
  original receipt (``replayed: true``); the same id with different content
  is rejected (``CONTENT_MISMATCH``).
* Cumulative printed copies per (order, book) may never exceed the order
  line -- an overprinting batch is rejected and not recorded.
* ``MACHINE_STOP_ORDER`` durably closes the order to further batches. A batch
  arriving after the stop (including a late/reordered one) is rejected with
  ``ORDER_STOPPED``. Stop is idempotent.
* ``MACHINE_STATUS`` is the reconciliation source of truth: the stopped flag,
  authoritative per-book totals and every original batch receipt.
* ``MACHINE_RECEIPT`` re-fetches one lost receipt by batch id.

A machine restart reopens the same directory and preserves every fact.
"""

from __future__ import annotations

import json
import os

from .canonical import content_hash, normalize_items
from .storage import _atomic_write


class PrintMachine:
    ENDPOINT_PREFIX = "machine-"

    def __init__(self, machine_id: str, directory: str):
        self.machine_id = machine_id
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.state_path = os.path.join(directory, "machine.json")
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.state = json.load(f)
            self.machine_id = self.state["machine_id"]
        else:
            self.state = {
                "machine_id": machine_id,
                # order_id -> {"lines": [...], "stopped": bool}
                "orders": {},
                # batch_id -> receipt dict (includes the request content hash)
                "batches": {},
                "batch_seq": 0,
            }
            self._save()

    @classmethod
    def reopen(cls, directory: str) -> "PrintMachine":
        with open(os.path.join(directory, "machine.json"), encoding="utf-8") as f:
            mid = json.load(f)["machine_id"]
        return cls(mid, directory)

    def _save(self) -> None:
        _atomic_write(self.state_path,
                      json.dumps(self.state, sort_keys=True, ensure_ascii=False))

    # -- handler ------------------------------------------------------------

    def handle_request(self, request: dict) -> dict:
        kind = request.get("kind")
        try:
            if kind == "MACHINE_START_ORDER":
                return self._start_order(request)
            if kind == "MACHINE_PRINT_BATCH":
                return self._print_batch(request)
            if kind == "MACHINE_STOP_ORDER":
                return self._stop_order(request)
            if kind == "MACHINE_ORDER_STATUS":
                return self._order_status(request)
            if kind == "MACHINE_RECEIPT":
                return self._receipt(request)
            if kind == "MACHINE_STATUS":
                return {"ok": True, "machine_id": self.machine_id,
                        "orders": sorted(self.state["orders"]),
                        "batches": len(self.state["batches"])}
            return {"ok": False, "code": "UNKNOWN_KIND",
                    "error": f"unknown machine request {kind!r}"}
        except ValueError as exc:
            return {"ok": False, "code": "BAD_REQUEST", "error": str(exc)}
        except Exception as exc:
            return {"ok": False, "code": "MACHINE_EXCEPTION",
                    "error": repr(exc)}

    # -- order plan ---------------------------------------------------------

    def _start_order(self, req: dict) -> dict:
        oid = str(req["order_id"])
        lines = normalize_items(req.get("lines"))
        if not lines:
            return {"ok": False, "code": "BAD_REQUEST", "error": "empty order lines"}
        existing = self.state["orders"].get(oid)
        if existing is not None:
            if existing["lines"] != lines:
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": f"order {oid} plan differs from registered plan"}
            return {"ok": True, "replayed": True,
                    "order_id": oid, "stopped": existing["stopped"],
                    "printed": self._printed_totals(oid)}
        self.state["orders"][oid] = {"lines": lines, "stopped": False}
        self._save()
        return {"ok": True, "replayed": False, "order_id": oid,
                "stopped": False, "printed": {b: 0 for b in
                                              (l["book_id"] for l in lines)}}

    # -- batches ------------------------------------------------------------

    def _batch_receipt(self, bid: str, oid: str, lines: list[dict],
                       seq: int) -> dict:
        return {
            "machine_id": self.machine_id,
            "batch_id": bid,
            "order_id": oid,
            "seq": seq,
            "lines": lines,
        }

    def _printed_totals(self, oid: str) -> dict[str, int]:
        totals: dict[str, int] = {}
        for receipt in self.state["batches"].values():
            if receipt["order_id"] != oid:
                continue
            for line in receipt["lines"]:
                totals[line["book_id"]] = totals.get(line["book_id"], 0) \
                    + line["copies"]
        return totals

    def _print_batch(self, req: dict) -> dict:
        bid = str(req["batch_id"])
        oid = str(req["order_id"])
        lines = normalize_items(req.get("lines"))
        bh = content_hash({"order_id": oid, "lines": lines})

        # Idempotent retry of the same batch id + same content.
        prior = self.state["batches"].get(bid)
        if prior is not None:
            if prior["order_id"] != oid or \
                    prior.get("content_hash") != bh:
                return {"ok": False, "code": "CONTENT_MISMATCH",
                        "error": f"batch {bid} already used with different content"}
            return {"ok": True, "replayed": True, "receipt":
                    {k: v for k, v in prior.items()
                     if k != "content_hash"}}

        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER",
                    "error": f"machine has no plan for order {oid}"}
        if order["stopped"]:
            return {"ok": False, "code": "ORDER_STOPPED",
                    "error": f"order {oid} is stopped; no new batches accepted"}

        plan = {l["book_id"]: l["copies"] for l in order["lines"]}
        for line in lines:
            if line["book_id"] not in plan:
                return {"ok": False, "code": "UNKNOWN_BOOK",
                        "error": f"batch line {line['book_id']} not in order {oid}"}

        totals = self._printed_totals(oid)
        for line in lines:
            already = totals.get(line["book_id"], 0)
            if already + line["copies"] > plan[line["book_id"]]:
                return {
                    "ok": False, "code": "OVERPRINT",
                    "error": (f"batch {bid} would overprint {line['book_id']}: "
                              f"already {already}, requested {line['copies']}, "
                              f"plan {plan[line['book_id']]}"),
                    "book_id": line["book_id"],
                    "already_printed": already,
                    "requested": line["copies"],
                    "plan_copies": plan[line["book_id"]]}

        # Durable batch record BEFORE replying: the fact survives a lost reply
        # and a machine restart.
        self.state["batch_seq"] += 1
        seq = self.state["batch_seq"]
        receipt = self._batch_receipt(bid, oid, lines, seq)
        record = dict(receipt)
        record["content_hash"] = bh
        self.state["batches"][bid] = record
        self._save()
        return {"ok": True, "replayed": False, "receipt": receipt}

    # -- stop / status / receipt replay ------------------------------------

    def _stop_order(self, req: dict) -> dict:
        oid = str(req["order_id"])
        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER", "order_id": oid}
        if not order["stopped"]:
            order["stopped"] = True
            self._save()
        return {"ok": True, "order_id": oid, "stopped": True,
                "printed": self._printed_totals(oid),
                "batches": self._order_receipts(oid)}

    def _order_receipts(self, oid: str) -> list[dict]:
        receipts = [
            {k: v for k, v in rec.items() if k != "content_hash"}
            for rec in self.state["batches"].values()
            if rec["order_id"] == oid
        ]
        receipts.sort(key=lambda r: r["seq"])
        return receipts

    def _order_status(self, req: dict) -> dict:
        oid = str(req["order_id"])
        order = self.state["orders"].get(oid)
        if order is None:
            return {"ok": False, "code": "UNKNOWN_ORDER", "order_id": oid}
        return {
            "ok": True, "machine_id": self.machine_id, "order_id": oid,
            "stopped": order["stopped"],
            "lines": order["lines"],
            "printed": self._printed_totals(oid),
            "batches": self._order_receipts(oid),
        }

    def _receipt(self, req: dict) -> dict:
        bid = str(req["batch_id"])
        rec = self.state["batches"].get(bid)
        if rec is None:
            return {"ok": False, "code": "UNKNOWN_BATCH", "batch_id": bid}
        return {"ok": True, "receipt":
                {k: v for k, v in rec.items() if k != "content_hash"}}
