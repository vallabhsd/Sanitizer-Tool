"""Tamper-evident action log. Every event is hash-chained to the previous one:
   hash_n = SHA-256(hash_(n-1) + event_n)
Changing, deleting or re-ordering any event breaks every hash after it."""
import json
from datetime import datetime

from .utils import sha256_bytes

GENESIS = "0" * 64


class EventLog:
    def __init__(self):
        self.events, self.head = [], GENESIS

    def add(self, step, status, detail):
        ev = {"time": datetime.now().isoformat(timespec="seconds"),
              "step": step, "status": status, "detail": detail}
        ev["hash"] = self.compute(self.head, ev)
        self.head = ev["hash"]
        self.events.append(ev)
        return ev

    @staticmethod
    def compute(prev_hash, ev):
        core = {k: ev[k] for k in ("time", "step", "status", "detail")}
        return sha256_bytes((prev_hash + json.dumps(core, sort_keys=True)).encode())


def chain_is_intact(events, expected_head):
    prev, ok = GENESIS, True
    for ev in events:
        if EventLog.compute(prev, ev) != ev["hash"]:
            ok = False
        prev = ev["hash"]
    return ok and prev == expected_head
