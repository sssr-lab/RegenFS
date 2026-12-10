"""Agent reservations on the SAME externally owned auditor reservation ledger.

Reserve must run before HTTP admission, not in an asynchronous event observer.
The unchanged legacy ledger uses output tokens including reasoning; total-token
limits must remain separately explicit until a common gate supports both units.
"""
from __future__ import annotations

import threading

from . import core


class PiReservations:
    def __init__(self, shared_budget):
        if not isinstance(shared_budget, core.GlobalBudget) or shared_budget.native_accounting:
            raise TypeError("requires the shared external GlobalBudget with explicit output-token semantics")
        self.budget = shared_budget
        self.requests = {}
        self.lock = threading.RLock()

    def reserve(self, request_id, max_output_tokens):
        with self.lock:
            if not isinstance(request_id, str) or not request_id or request_id in self.requests:
                raise ValueError("missing or duplicate Pi transport request identity")
            reservation = self.budget.reserve(max_output_tokens, "agent")
            self.requests[request_id] = {"reservation": reservation, "settled": False}
            return reservation

    def settle(self, request_id, usage=None):
        with self.lock:
            record = self.requests[request_id]
            if record["settled"]:
                raise ValueError("Pi request already settled")
            # These are Pi SDK Usage fields, not inferred console totals.
            usage = usage if isinstance(usage, dict) else {}
            output = usage.get("output")
            normalized = {"output_tokens": output, "input_tokens": usage.get("input"),
                          "total_tokens": usage.get("totalTokens")}
            charge = self.budget.settle(record["reservation"], output, normalized)
            record["settled"] = True
            return charge

    def settle_unknown(self):
        """Conservatively charge requests lost at abort/restore; never refund them."""
        with self.lock:
            for identity, record in self.requests.items():
                if not record["settled"]:
                    self.settle(identity)

    def require_settled(self):
        if any(not item["settled"] for item in self.requests.values()):
            raise RuntimeError("auditor handoff requires settled external agent reservations")
        self.budget.require_time()
