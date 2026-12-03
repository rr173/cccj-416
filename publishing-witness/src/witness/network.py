"""Deterministic simulated network with virtual time.

Everything is in-process single-threaded with an explicit event queue, so a
scenario run is fully reproducible given a random seed. It simulates:

  * bounded message latency (with jitter, including reordering),
  * total network partitions between groups of endpoints,
  * selective one-way message loss,
  * witnesses being temporarily unreachable or permanently shut down,
  * independent witness disks (each Witness has its own directory), which
    survive a shutdown if the directory is kept.

Delays and partitions are *only* simulated: no real timers, sockets, or
printing. Two kinds of endpoint exist:
  * registered handlers (witnesses),
  * registered clients (issuers/editors) that only originate RPCs.
A request is delivered by calling handler.handle_request(...) at a later
virtual time, provided the link is still up at both send and delivery time.
"""

from __future__ import annotations

import heapq
import random
from dataclasses import dataclass, field


@dataclass(order=True)
class _Event:
    due: float
    seq: int
    target: str = field(compare=False)
    payload: dict = field(compare=False)
    callback: object = field(compare=False, default=None)


class Network:
    def __init__(self, seed: int = 20261203):
        self.handlers: dict[str, object] = {}
        self.clients: set[str] = set()
        self.events: list[_Event] = []
        self.now = 0.0
        self._seq = 0
        self.rng = random.Random(seed)
        # Reachable set: None means everyone reachable; otherwise endpoints
        # outside the set are black-holed.
        self.reachable: set[str] | None = None
        # Explicit bidirectional link blocks: set of frozenset({a, b}).
        self.blocked_links: set[frozenset[str]] = set()
        # One-way loss probability per ordered pair (src -> dst).
        self.loss: dict[tuple[str, str], float] = {}
        self.min_delay = 0.5
        self.max_delay = 2.0
        self.rpc_timeout = 10.0
        self.delivered = 0
        self.dropped = 0
        # Response interceptors: (src, dst) -> callable(response)->bool.
        # Returning False swallows the reply (models a response lost after the
        # witness already durably handled the request).
        self.interceptors: dict[tuple[str, str], object] = {}

    def register(self, name: str, handler) -> None:
        self.handlers[name] = handler

    def register_client(self, name: str) -> None:
        """Register an endpoint that only sends requests (issuer/editor)."""
        self.clients.add(name)

    def _endpoints(self) -> set[str]:
        return set(self.handlers) | self.clients

    # -- topology controls --------------------------------------------------

    def partition(self, group_a: list[str], group_b: list[str]) -> None:
        """Block every link between the two groups."""
        for a in group_a:
            for b in group_b:
                self.blocked_links.add(frozenset((a, b)))

    def heal(self) -> None:
        self.blocked_links.clear()
        self.reachable = None
        self.loss.clear()

    def isolate(self, name: str) -> None:
        for other in self._endpoints():
            if other != name:
                self.blocked_links.add(frozenset((name, other)))

    def shut_down(self, name: str) -> None:
        """Permanent shutdown: unregister the handler but keep its disk."""
        self.isolate(name)
        self.handlers.pop(name, None)
        self.clients.discard(name)

    def set_loss(self, src: str, dst: str, probability: float) -> None:
        self.loss[(src, dst)] = probability

    def intercept_replies(self, server: str, client: str, predicate) -> None:
        """Drop replies from `server` to `client` while predicate(resp) is True."""
        self.interceptors[(server, client)] = predicate

    def clear_interceptors(self) -> None:
        self.interceptors.clear()

    # -- delivery -----------------------------------------------------------

    def _link_up(self, src: str, dst: str) -> bool:
        """Whether a *request* from src to a handler dst can be delivered."""
        if src not in self._endpoints() or dst not in self._endpoints():
            return False
        # Only handler endpoints can answer; a client cannot be a target.
        if dst not in self.handlers:
            return False
        if frozenset((src, dst)) in self.blocked_links:
            return False
        if self.reachable is not None and (
                src not in self.reachable or dst not in self.reachable):
            return False
        return True

    def _reply_link_up(self, server: str, client: str) -> bool:
        """Whether a reply from a handler back to any endpoint can flow."""
        if client not in self._endpoints() or server not in self.handlers:
            return False
        if frozenset((server, client)) in self.blocked_links:
            return False
        if self.reachable is not None and (
                server not in self.reachable or client not in self.reachable):
            return False
        return True

    def _deliver_reply(self, ev, src: str, response: dict) -> None:
        if ev.callback is None or not self._reply_link_up(ev.target, src):
            return
        guard = self.interceptors.get((ev.target, src))
        if guard is not None and not guard(response):
            self.dropped += 1
            return
        ev.callback(response)

    def send(self, src: str, dst: str, request: dict,
             on_response=None) -> None:
        """Queue one request; the response is delivered via on_response."""
        if not self._link_up(src, dst):
            self.dropped += 1
            return
        if self.rng.random() < self.loss.get((src, dst), 0.0):
            self.dropped += 1
            return
        delay = self.rng.uniform(self.min_delay, self.max_delay)
        self._seq += 1
        env = dict(request)
        env["_src"] = src
        heapq.heappush(
            self.events,
            _Event(self.now + delay, self._seq, dst, env, on_response),
        )

    def run_until_idle(self, max_events: int = 100_000) -> int:
        """Process every queued event. Returns the number processed."""
        processed = 0
        while self.events and processed < max_events:
            ev = heapq.heappop(self.events)
            self.now = ev.due
            handler = self.handlers.get(ev.target)
            src = ev.payload.get("_src", "?")
            if handler is None or not self._link_up(src, ev.target):
                self.dropped += 1
                processed += 1
                continue
            request = {k: v for k, v in ev.payload.items() if k != "_src"}
            try:
                response = handler.handle_request(request)
            except Exception as exc:  # a faulty node would not reply
                response = {"ok": False, "error": repr(exc)}
            self.delivered += 1
            self._deliver_reply(ev, src, response)
            processed += 1
        return processed

    def rpc(self, src: str, dst: str, request: dict) -> dict | None:
        """Synchronous-style RPC over bounded-delay links.

        Drains every event due up to the simulated timeout. Virtual time only
        advances by processing events, so the deadline is recomputed against
        the clock after each delivery. Returns None on a down link or timeout.
        """
        if not self._link_up(src, dst):
            return None
        box: list[dict] = []
        start = self.now
        deadline = start + self.rpc_timeout
        self.send(src, dst, request, on_response=box.append)
        while not box and self.events:
            if self.events[0].due > deadline:
                break
            ev = heapq.heappop(self.events)
            self.now = ev.due
            handler = self.handlers.get(ev.target)
            s = ev.payload.get("_src", "?")
            if handler is None or not self._link_up(s, ev.target):
                self.dropped += 1
                continue
            inner = {k: v for k, v in ev.payload.items() if k != "_src"}
            try:
                response = handler.handle_request(inner)
            except Exception as exc:
                response = {"ok": False, "error": repr(exc)}
            self.delivered += 1
            self._deliver_reply(ev, s, response)
        return box[0] if box else None
