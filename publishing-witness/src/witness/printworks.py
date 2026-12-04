"""Callable service entry for the print-quota ledger and transfer service.

:class:`PrintService` is the facade the scenario scripts (and a real caller of
this simulated environment) use. It owns a simulated :class:`~witness.network.Network`,
the per-factory :class:`~witness.quota.QuotaLedger` handlers and the
independent :class:`~witness.machine.PrintMachine` handlers.

Every operation is expressed as idempotent RPCs through the simulated network,
so link interruption, reply loss, reordered/late requests and handler
restarts are exercised exactly as in the witness suite:

* ``create_order`` reserves the whole order atomically after offline
  credential verification; same id + same content replays, changed content is
  rejected.
* ``print_batch`` drives the machine's idempotent batch API; a ``None`` reply
  means "unknown outcome, retry the same batch id", never "printed nothing".
* ``settle_order`` reconciles with the machine: stop confirmation +
  authoritative status + receipts, then releases only the unprinted
  remainder. Until the machine's stop and totals are confirmed the quota
  stays in ``order_reserved`` and the call returns ``WAIT``.
* ``create_transfer`` / ``cancel_transfer`` / ``accept_transfer`` drive the
  two-party escrow; ``reconcile_transfer`` resumes an unfinished transfer
  with the original id after a partition or restart, needing only the two
  factories.

The whole environment (ledgers and machines) is reopenable from disk via
:func:`reopen_environment`.
"""

from __future__ import annotations

import json
import os

from .machine import PrintMachine
from .network import Network
from .quota import (
    QuotaLedger,
    RECEIVED,
    RETURNED,
    SETTLED,
    WAIT,
    validate_config,
)

FACTORY_EP = QuotaLedger.ENDPOINT_PREFIX
MACHINE_EP = PrintMachine.ENDPOINT_PREFIX


class PrintService:
    """High-level, retry-safe entry point."""

    def __init__(self, net: Network, base_dir: str,
                 anchors: dict[str, bytes], config: dict):
        self.net = net
        self.base_dir = base_dir
        self.anchors = anchors
        self.config = config
        self.ledgers: dict[str, QuotaLedger] = {
            fid: net.handlers[f"{FACTORY_EP}{fid}"]
            for fid in config["factories"]}
        self.machines: dict[str, PrintMachine] = {
            m["id"]: net.handlers[f"{MACHINE_EP}{m['id']}"]
            for m in config["machines"]}
        self.machine_factory = {m["id"]: m["factory"]
                                for m in config["machines"]}

    # -- low level RPC helpers ---------------------------------------------

    def _factory_call(self, fid: str, request: dict) -> dict | None:
        ep = f"{FACTORY_EP}{fid}"
        return self.net.rpc(ep, ep, request)

    def _peer_call(self, src_fid: str, dst_fid: str,
                   request: dict) -> dict | None:
        return self.net.rpc(f"{FACTORY_EP}{src_fid}",
                            f"{FACTORY_EP}{dst_fid}", request)

    def _machine_call(self, fid: str, mid: str, request: dict) -> dict | None:
        return self.net.rpc(f"{FACTORY_EP}{fid}",
                            f"{MACHINE_EP}{mid}", request)

    # -- credentials --------------------------------------------------------

    def install_credential(self, fid: str, book_id: str,
                            credential: dict) -> dict:
        r = self._factory_call(fid, {
            "kind": "CRED_INSTALL", "book_id": book_id,
            "credential": credential})
        return r if r is not None else {"ok": False, "code": "UNREACHABLE"}

    def install_credentials(self, credentials: dict[str, dict],
                            factories: list[str] | None = None) -> dict:
        """Install ``{book_id: credential}`` into every (or named) factory."""
        fids = factories or self.config["factories"]
        report = {}
        for fid in fids:
            report[fid] = {}
            for book_id, cred in credentials.items():
                report[fid][book_id] = self.install_credential(
                    fid, book_id, cred)
        return report

    # -- queries ------------------------------------------------------------

    def query_factory(self, fid: str) -> dict:
        r = self._factory_call(fid, {"kind": "QUERY_FACTORY"})
        return r if r is not None else {"ok": False, "code": "UNREACHABLE"}

    def query_order(self, fid: str, order_id: str) -> dict:
        r = self._factory_call(fid, {"kind": "QUERY_ORDER",
                                     "order_id": order_id})
        return r if r is not None else {"ok": False, "code": "UNREACHABLE"}

    def query_transfer(self, fid: str, transfer_id: str) -> dict:
        r = self._factory_call(fid, {"kind": "QUERY_TRANSFER",
                                     "transfer_id": transfer_id})
        return r if r is not None else {"ok": False, "code": "UNREACHABLE"}

    def conservation(self) -> dict:
        """Global cap invariant: four live buckets sum to the cap per book."""
        per_book: dict[str, dict] = {}
        for fid in self.config["factories"]:
            q = self.query_factory(fid)
            if not q.get("ok"):
                return {"ok": False, "reason": f"factory {fid} unreachable"}
            for book_id, b in q["factory"]["books"].items():
                d = per_book.setdefault(book_id, {
                    "cap": b["cap"], "sum": 0, "by_factory": {}})
                d["sum"] += (b["available"] + b["order_reserved"]
                             + b["printed_confirmed"]
                             + b["transfer_out_pending"])
                d["by_factory"][fid] = b
        books_ok = all(d["sum"] == d["cap"] for d in per_book.values())
        nonnegative = all(
            all(b[k] >= 0 for k in ("available", "order_reserved",
                                    "printed_confirmed",
                                    "transfer_out_pending"))
            for d in per_book.values() for b in d["by_factory"].values())
        return {"ok": books_ok and nonnegative, "books": per_book}

    # -- print orders -------------------------------------------------------

    def create_order(self, fid: str, order_id: str, items: dict | list,
                     machine_id: str | None = None) -> dict:
        """Atomically verify credentials and reserve the whole order.

        Returns the ledger response (``ok`` plus ``order`` view). A retry with
        the same id and identical items returns the original order with
        ``replayed: true`` and no second reservation.
        """
        req = {"kind": "ORDER_PUT", "order_id": order_id, "items": items}
        if machine_id is not None:
            req["machine_id"] = machine_id
        r = self._factory_call(fid, req)
        return r if r is not None else {"ok": False, "code": "UNREACHABLE"}

    def print_batch(self, fid: str, order_id: str, batch_id: str,
                    lines: dict | list, machine_id: str | None = None) -> dict:
        """Print one idempotent batch against the order's machine.

        The order's registered plan is (re)asserted first, then the batch is
        sent. A lost/unknown outcome is reported as ``UNREACHABLE``/a machine
        error; repeating the exact same call is safe.
        """
        order_q = self.query_order(fid, order_id)
        if not order_q.get("ok"):
            return order_q
        order = order_q["order"]
        mid = machine_id or order.get("machine_id")
        if not mid:
            return {"ok": False, "code": "NO_MACHINE",
                    "error": f"order {order_id} has no machine_id"}
        # Ensure the durable plan exists on the machine (idempotent).
        start = self._machine_call(fid, mid, {
            "kind": "MACHINE_START_ORDER", "order_id": order_id,
            "lines": order["items"]})
        if start is None:
            return {"ok": False, "code": "UNREACHABLE", "stage": "start_order",
                    "machine_id": mid}
        if not start.get("ok"):
            return start
        r = self._machine_call(fid, mid, {
            "kind": "MACHINE_PRINT_BATCH", "batch_id": batch_id,
            "order_id": order_id, "lines": lines})
        return r if r is not None else {
            "ok": False, "code": "UNREACHABLE", "stage": "print_batch",
            "machine_id": mid, "batch_id": batch_id}

    def machine_status(self, mid: str, order_id: str,
                       fid: str | None = None) -> dict | None:
        fid = fid or self.machine_factory.get(mid)
        return self._machine_call(fid, mid, {
            "kind": "MACHINE_ORDER_STATUS", "order_id": order_id})

    def settle_order(self, fid: str, order_id: str) -> dict:
        """Reconcile one order to a definite SETTLED outcome or WAIT.

        Drives: ledger SETTLING marker -> machine STOP (durable no-new-batches)
        -> machine STATUS (authoritative printed totals + receipts) -> ledger
        atomic settlement releasing unprinted copies. Safe to call repeatedly
        after faults/restarts.
        """
        begin = self._factory_call(fid, {
            "kind": "ORDER_SETTLE_BEGIN", "order_id": order_id})
        if begin is None:
            return {"settled": False, "status": WAIT, "reason": "ledger unreachable"}
        if not begin.get("ok"):
            return {"settled": False, "status": "ERROR", "reason": begin.get("error"),
                    "response": begin}
        if begin["order"]["state"] == SETTLED:
            return {"settled": True, "status": SETTLED,
                    "order": begin["order"]}

        order = begin["order"]
        mid = order.get("machine_id")
        if not mid:
            return {"settled": False, "status": WAIT,
                    "reason": "order has no machine; cannot confirm prints"}

        stop = self._machine_call(fid, mid, {
            "kind": "MACHINE_STOP_ORDER", "order_id": order_id})
        if stop is None:
            return {"settled": False, "status": WAIT,
                    "reason": "machine unreachable at stop confirmation",
                    "order": order}
        if not stop.get("ok"):
            return {"settled": False, "status": WAIT,
                    "reason": f"machine stop rejected: {stop.get('code')}",
                    "machine": stop, "order": order}

        status = self._machine_call(fid, mid, {
            "kind": "MACHINE_ORDER_STATUS", "order_id": order_id})
        if status is None:
            return {"settled": False, "status": WAIT,
                    "reason": "machine unreachable at status reconciliation",
                    "order": order}
        if not status.get("ok") or not status.get("stopped"):
            return {"settled": False, "status": WAIT,
                    "reason": "machine stop not durably confirmed",
                    "machine": status, "order": order}

        apply = self._factory_call(fid, {
            "kind": "ORDER_SETTLE_APPLY", "order_id": order_id,
            "stopped": True, "printed": status.get("printed", {}),
            "batches": status.get("batches", []), "machine_id": mid})
        if apply is None:
            # The apply reply may have been lost; check the durable result.
            check = self.query_order(fid, order_id)
            if check.get("ok") and check["order"]["state"] == SETTLED:
                return {"settled": True, "status": SETTLED,
                        "order": check["order"]}
            return {"settled": False, "status": WAIT,
                    "reason": "settlement apply reply lost; retry"}
        if not apply.get("ok"):
            return {"settled": False, "status": "ERROR",
                    "reason": apply.get("error"), "response": apply,
                    "order": order}
        return {"settled": True, "status": SETTLED, "order": apply["order"]}

    # -- transfers ----------------------------------------------------------

    def create_transfer(self, fid: str, transfer_id: str, items: dict | list,
                        to_fid: str) -> dict:
        """Create a whole-sheet outgoing transfer and deliver its offer.

        The sender's quota is locked durably first; the offer RPC is then sent
        to the receiver. A lost offer reply is healed by retrying this same
        call (the ledger operation is idempotent and re-sends the offer).
        """
        r = self._factory_call(fid, {
            "kind": "TRANSFER_NEW", "transfer_id": transfer_id,
            "to_factory": to_fid, "items": items})
        if r is None:
            return {"ok": False, "code": "UNREACHABLE", "stage": "transfer_new"}
        if not r.get("ok"):
            return r
        t = r["transfer"]
        offer = self._peer_call(fid, to_fid, {
            "kind": "XFER_OFFER", "transfer_id": transfer_id,
            "sender": fid, "receiver": to_fid, "items": items,
            "content_hash": t["content_hash"]})
        view = self.query_transfer(fid, transfer_id)
        return {
            "ok": True,
            "replayed": r.get("replayed", False),
            "offer_acked": bool(offer is not None and offer.get("ok")),
            "offer_response": offer,
            "transfer": view.get("transfer", t),
        }

    def cancel_transfer(self, fid: str, transfer_id: str) -> dict:
        """Request cancellation at the sender's durable decision point."""
        r = self._factory_call(fid, {
            "kind": "TRANSFER_CANCEL", "transfer_id": transfer_id})
        if r is None:
            return {"ok": False, "code": "UNREACHABLE"}
        if not r.get("ok"):
            return r
        # Propagate the sender's decision to the receiver best-effort;
        # reconcile_transfer provides the guaranteed repair path.
        self._push_decision(fid, transfer_id)
        view = self.query_transfer(fid, transfer_id)
        return {"ok": True, "outcome": r.get("outcome"),
                "transfer": view.get("transfer", r.get("transfer"))}

    def accept_transfer(self, fid: str, transfer_id: str) -> dict:
        """Receiver takes the whole sheet; races with sender cancellation.

        Returns status RECEIVED / RETURNED / WAIT. On WAIT nothing is credited
        and no timeout-driven rollback happens; retry or reconcile.
        """
        local_q = self.query_transfer(fid, transfer_id)
        if not local_q.get("ok"):
            return {"ok": False, "status": WAIT,
                    "code": local_q.get("code", "UNKNOWN"),
                    "reason": "receiver has no transfer record yet"}
        local = local_q["transfer"]
        if local["status"] == RECEIVED:
            return {"ok": True, "status": RECEIVED, "transfer": local}
        if local["status"] == RETURNED:
            return {"ok": True, "status": RETURNED, "transfer": local}

        sender = local["sender"]
        r = self._peer_call(fid, sender, {
            "kind": "XFER_ACCEPT", "transfer_id": transfer_id,
            "content_hash": local["content_hash"]})
        if r is None:
            return {"ok": False, "status": WAIT, "code": "UNREACHABLE",
                    "reason": "sender unreachable; acceptance undetermined"}
        if r.get("ok") and r.get("outcome") == "COMMITTED":
            applied = self._factory_call(fid, {
                "kind": "TRANSFER_APPLY_COMMIT", "transfer_id": transfer_id,
                "sender": sender, "items": local["items"],
                "content_hash": local["content_hash"]})
            view = self.query_transfer(fid, transfer_id)
            durable = view.get("transfer", {})
            if durable.get("status") == RECEIVED:
                return {"ok": True, "status": RECEIVED,
                        "applied": applied, "transfer": durable}
            return {"ok": False, "status": WAIT,
                    "reason": "commit decision received but local apply "
                              "not confirmed; retry",
                    "applied": applied, "transfer": durable}
        if not r.get("ok") and r.get("outcome") == "ABORTED":
            self._factory_call(fid, {
                "kind": "TRANSFER_APPLY_ABORT", "transfer_id": transfer_id})
            view = self.query_transfer(fid, transfer_id)
            durable = view.get("transfer", local)
            return {"ok": True, "status": durable.get("status", RETURNED),
                    "transfer": durable, "sender_response": r}
        return {"ok": False, "status": WAIT, "sender_response": r,
                "reason": r.get("error", "undetermined")}

    def _push_decision(self, fid: str, transfer_id: str) -> dict | None:
        """Push the sender's terminal decision to the receiver ledger."""
        q = self.query_transfer(fid, transfer_id)
        if not q.get("ok"):
            return None
        t = q["transfer"]
        if t["side"] != "sender" or t["status"] == WAIT:
            return None
        outcome = "COMMITTED" if t["status"] == RECEIVED else "ABORTED"
        return self._peer_call(fid, t["receiver"], {
            "kind": "XFER_DECISION", "transfer_id": transfer_id,
            "sender": fid, "outcome": outcome,
            "items": t["items"], "content_hash": t["content_hash"]})

    def reconcile_transfer(self, fid: str, transfer_id: str) -> dict:
        """Resume/repair one transfer after loss, partition or restart.

        Sender with a terminal decision pushes it to the receiver. Receiver
        with an open offer queries the sender and applies the durable outcome.
        An still-undecided sender yields WAIT on both sides.
        """
        q = self.query_transfer(fid, transfer_id)
        if not q.get("ok"):
            return {"ok": False, "status": WAIT,
                    "code": q.get("code", "UNREACHABLE")}
        t = q["transfer"]
        if t["side"] == "sender":
            if t["status"] != WAIT:
                self._push_decision(fid, transfer_id)
            return self.query_transfer(fid, transfer_id)
        # Receiver side.
        if t["status"] == WAIT and t["local_state"] == "OFFERED":
            peer = t["sender"]
            pq = self._peer_call(fid, peer, {
                "kind": "XFER_QUERY", "transfer_id": transfer_id})
            if pq is not None and pq.get("ok"):
                ps = pq["transfer"]["local_state"]
                if ps == "COMMITTED":
                    self._factory_call(fid, {
                        "kind": "TRANSFER_APPLY_COMMIT",
                        "transfer_id": transfer_id, "sender": peer,
                        "items": t["items"],
                        "content_hash": t["content_hash"]})
                elif ps == "ABORTED":
                    self._factory_call(fid, {
                        "kind": "TRANSFER_APPLY_ABORT",
                        "transfer_id": transfer_id})
        return self.query_transfer(fid, transfer_id)

    def reconcile_all(self, fid: str) -> list[dict]:
        """Reconcile every transfer visible at one factory."""
        q = self.query_factory(fid)
        if not q.get("ok"):
            return []
        out = []
        for t in q["factory"]["transfers"]:
            out.append(self.reconcile_transfer(fid, t["transfer_id"]))
        return out

    # -- async race helpers (for interleaving tests) ------------------------

    def send_raw(self, src: str, dst: str, request: dict,
                 on_response=None) -> None:
        """Queue a raw RPC event through the simulated network."""
        self.net.send(src, dst, request, on_response=on_response)

    def run_network(self) -> int:
        return self.net.run_until_idle()


# -- environment lifecycle --------------------------------------------------

def setup_environment(base_dir: str, spec: dict,
                      anchors: dict[str, bytes],
                      seed: int = 20261204) -> PrintService:
    """Create a fresh quota environment with independent disks.

    ``spec`` is the quota configuration (see :func:`validate_config`). The
    validated configuration is written to ``base_dir/config.json`` so a
    later restart can reconstruct the same environment.
    """
    config = validate_config(spec)
    os.makedirs(base_dir, exist_ok=True)
    with open(os.path.join(base_dir, "config.json"), "w",
              encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2, sort_keys=True)

    net = Network(seed=seed)
    for fid in config["factories"]:
        directory = os.path.join(base_dir, "factories", fid, "ledger")
        ledger = QuotaLedger(fid, directory, config=config, anchors=anchors)
        net.register(f"{FACTORY_EP}{fid}", ledger)
    for m in config["machines"]:
        mid = m["id"]
        directory = os.path.join(base_dir, "machines", mid)
        machine = PrintMachine(mid, directory)
        net.register(f"{MACHINE_EP}{mid}", machine)
    return PrintService(net, base_dir, anchors, config)


def reopen_environment(base_dir: str, anchors: dict[str, bytes],
                       seed: int = 20261205) -> PrintService:
    """Re-open every factory ledger and print machine from its disk.

    A brand-new simulated network is used (as in the witness restart tests);
    all durable facts and identities survive.
    """
    with open(os.path.join(base_dir, "config.json"), encoding="utf-8") as f:
        config = json.load(f)
    config = validate_config(config)

    net = Network(seed=seed)
    for fid in config["factories"]:
        directory = os.path.join(base_dir, "factories", fid, "ledger")
        ledger = QuotaLedger.reopen(directory, anchors)
        net.register(f"{FACTORY_EP}{fid}", ledger)
    for m in config["machines"]:
        mid = m["id"]
        directory = os.path.join(base_dir, "machines", mid)
        machine = PrintMachine.reopen(directory)
        net.register(f"{MACHINE_EP}{mid}", machine)
    return PrintService(net, base_dir, anchors, config)
