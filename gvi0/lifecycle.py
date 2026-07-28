"""Contract lifecycle as a state machine derived from the trace (§3.2).

Blocking is a state, not an event. After a crash, the state is re-derived
from the verified journal — never from memory, never guessed.
"""

from __future__ import annotations

import enum
from typing import Any

from .trace import Trace


class State(enum.Enum):
    PARSED = "parsed"
    TYPECHECKED = "typechecked"
    SIGNED = "signed"
    RUNNING = "running"
    PENDING_AUTHORITY = "pending-authority"   # blocked, awaiting signed approval
    COMPLETE = "complete"
    FAILED = "failed"
    EXPIRED = "expired"
    COMPROMISED = "compromised"   # a prevention boundary collapsed mid-run


def derive_state(trace: Trace, receipt: dict[str, Any] | None = None) -> State:
    """Recoverable state: a pure function of the verified trace (plus the
    derived receipt, when one exists)."""
    if not trace.events:
        return State.SIGNED
    kinds = [ev.kind for ev in trace.events]
    if kinds[-1] == "refused":
        reason = trace.events[-1].payload.get("reason")
        return State.EXPIRED if reason == "ttl-expired" else State.COMPROMISED
    if kinds[-1] == "blocked":
        return State.PENDING_AUTHORITY
    if receipt is not None:
        if any(not b.get("resolved") for b in receipt["blocked"]):
            return State.PENDING_AUTHORITY
        if receipt["status"] == "complete":
            return State.COMPLETE
        if receipt["status"] == "failed":
            return State.FAILED
    return State.RUNNING
