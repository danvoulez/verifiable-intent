"""Effect adapters — the boundary where intents stop being descriptions and
become changes in the world (the review's conceptual gap, closed).

The Executor never does I/O. It DISPATCHES to an adapter keyed by effect id.
Four operations make the trust properties possible:

  execute   — actually change the world. MUST be idempotent on
              intent.digest(): the same intent retried must not double-apply.
  observe   — INDEPENDENTLY read the world and return the fields the
              contract's verify section judges. Caller-supplied outputs are
              not verification (v0.6 quarantines them).
  reconcile — after a crash between attempt and result, answer from the
              world itself whether the intent landed. Evidence, not guessing.

FENCING (v0.9, audit N1): a timed lease cannot fence an external effect by
itself — a displaced worker's in-flight dispatch would still mutate the
world after a successor reclaimed the journal. So every call carries a
monotonically increasing fencing token (the lease epoch), and the WORLD
rejects mutations from stale owners. The journal's CAS detects forks; the
fencing token prevents them from reaching the world in the first place.
Production adapters must check the token transactionally, inside the same
commit as the mutation.

SimulatedLedger is the reference adapter: real state, real mutation, real
observation, real fencing — in memory, so the proofs are deterministic.
It models a SINGLE-effect world; a multi-effect deployment needs one
adapter instance (or explicit namespacing) per effect.
"""

from __future__ import annotations

from typing import Any, Protocol


class EffectAdapter(Protocol):
    principal: str  # REGISTERED principal that stands behind execute/observe evidence

    def execute(self, effect: dict[str, Any], intent: Any,
                fencing_token: int) -> dict[str, Any]:
        """Apply the effect. Returns {"ok": True, "evidence": {...}} or
        {"ok": False, "error": str}. Idempotent on intent.digest().
        MUST reject a fencing_token older than the newest owner the world
        has seen — BEFORE any mutation becomes durable."""

    def observe(self, effect: dict[str, Any], intents: list[Any],
                fencing_token: int | None = None) -> dict[str, Any]:
        """Independently observe the world; returns output fields.
        A read: registers the caller's epoch but is never rejected."""

    def sign_observation(self, canonical_observation: bytes) -> str:
        """Authenticate the observation with the observer's own key (v0.7 C3).
        The signature binds contract, run, effect, intent set, and fields."""

    def reconcile(self, intent: Any, fencing_token: int | None = None) -> str:
        """"applied" | "not-applied" — from the world's own records.
        A read: registers the caller's epoch but is never rejected."""


class SimulatedLedger:
    """A ledger with `mismatched_entries` broken rows. fix-mismatch repairs
    exactly one row per unique intent; observe counts what is actually left.
    Observations are signed with the observer principal's Ed25519 key.
    Mutations are fenced: a stale writer's execute is refused before the
    world changes (audit N1)."""

    def __init__(self, mismatched_entries: int, observer_key: Any = None,
                 principal: str = "ledger-observer") -> None:
        self.principal = principal
        self._observer_key = observer_key
        self._remaining = mismatched_entries
        self._applied: dict[str, dict[str, Any]] = {}  # intent_digest -> evidence
        self._max_fencing_token = -1

    def _fence(self, token: int) -> bool:
        """The world's side of the fencing protocol: remember the newest
        owner; refuse mutations from anyone older."""
        if token < self._max_fencing_token:
            return False
        self._max_fencing_token = token
        return True

    def sign_observation(self, canonical_observation: bytes) -> str:
        if self._observer_key is None:
            raise RuntimeError("SimulatedLedger has no observer key; observations must be signed")
        return self._observer_key.sign(canonical_observation)

    def execute(self, effect: dict[str, Any], intent: Any,
                fencing_token: int = 0) -> dict[str, Any]:
        if not self._fence(fencing_token):
            return {"ok": False,
                    "error": f"stale fencing token {fencing_token}; a newer writer "
                             f"owns this world (epoch {self._max_fencing_token})"}
        digest = intent.digest()
        if digest in self._applied:
            return {"ok": True, "evidence": {**self._applied[digest], "idempotent_replay": True}}
        if self._remaining <= 0:
            return {"ok": False, "error": "no mismatch left to fix"}
        self._remaining -= 1
        evidence = {"entry_fixed": True, "remaining_after": self._remaining}
        self._applied[digest] = evidence
        return {"ok": True, "evidence": evidence}

    def observe(self, effect: dict[str, Any], intents: list[Any],
                fencing_token: int | None = None) -> dict[str, Any]:
        if fencing_token is not None:
            self._max_fencing_token = max(self._max_fencing_token, fencing_token)
        return {"mismatches": self._remaining, "balanced": self._remaining == 0}

    def reconcile(self, intent: Any, fencing_token: int | None = None) -> str:
        if fencing_token is not None:
            self._max_fencing_token = max(self._max_fencing_token, fencing_token)
        return "applied" if intent.digest() in self._applied else "not-applied"
