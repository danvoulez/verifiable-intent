"""Signed hash-chained trace, durable journal, and receipt derivation (§3.3).

v0.2 hardening:
  - every event is attested by the Executor's Ed25519 key; the Operator (LLM)
    proposes intents but cannot write trace events itself
  - the journal is append-only with fsync; recovery re-verifies the whole
    chain and every signature before a single event is trusted
  - the receipt remains a deterministic fold; ratification lives in authority.py
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .crypto import KeyPair, verify
from .errors import GVIError

GENESIS = b"\x00" * 32

_TRACE_LINE_KEYS = {"seq", "kind", "payload", "prev_digest", "digest", "attest"}


def canonical(obj: Any) -> bytes:
    """Deterministic bytes. allow_nan=False: NaN/Infinity are not numbers this
    system will ever sign, hash, or compare (audit H7 — NaN fails every
    comparison, so any acceptance of it is a fail-open)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


@dataclass(frozen=True)
class TraceEvent:
    seq: int
    kind: str  # "effect-applied" | "output" | "blocked" | "refused"
    payload: dict[str, Any]
    prev_digest: str
    digest: str
    attest: str  # executor Ed25519 signature over the digest


def _body(seq: int, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"seq": seq, "kind": kind, "payload": payload}


def _chain_digest(prev_hex: str, body: dict[str, Any]) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + canonical(body)).hexdigest()


class Trace:
    def __init__(self, executor_key: KeyPair, journal_path: Path | None = None) -> None:
        self._key = executor_key
        self._events: list[TraceEvent] = []
        self._journal = journal_path
        self.torn_tail_discarded = False
        if self._journal is not None:
            self._journal.parent.mkdir(parents=True, exist_ok=True)

    @property
    def events(self) -> list[TraceEvent]:
        return list(self._events)

    @property
    def digest(self) -> str:
        return self._events[-1].digest if self._events else GENESIS.hex()

    def _check_cas(self) -> None:
        """Compare-and-swap on the chain digest (audit C5): before appending,
        the journal's tail digest on disk must equal our in-memory head. If a
        competing writer appended since, the next append FORKS — fail loud,
        never silently build on another writer's events."""
        if self._journal is None or not self._journal.exists():
            return
        last_line = ""
        with self._journal.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        if not last_line:
            return
        try:
            tail = json.loads(last_line)
        except json.JSONDecodeError:
            raise GVIError(
                "GVI-EXEC-FORK",
                "journal tail is unreadable before append; refusing to build on a "
                "possibly torn or foreign head",
            ) from None
        if tail.get("digest") != self.digest:
            raise GVIError(
                "GVI-EXEC-FORK",
                f"journal head moved: on-disk tail {str(tail.get('digest'))[:12]} != "
                f"in-memory head {self.digest[:12]}; a competing writer was here",
            )

    def append(self, kind: str, payload: dict[str, Any]) -> TraceEvent:
        self._check_cas()
        body = _body(len(self._events), kind, payload)
        digest = _chain_digest(self.digest, body)
        ev = TraceEvent(seq=body["seq"], kind=kind, payload=payload,
                        prev_digest=self.digest, digest=digest,
                        attest=self._key.sign(bytes.fromhex(digest)))
        if self._journal is not None:
            with self._journal.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "seq": ev.seq, "kind": ev.kind, "payload": ev.payload,
                    "prev_digest": ev.prev_digest, "digest": ev.digest, "attest": ev.attest,
                }, allow_nan=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        self._events.append(ev)
        return ev

    @staticmethod
    def verify_event(ev: TraceEvent, expected_seq: int, prev_hex: str, verify_key: str) -> bool:
        body = _body(expected_seq, ev.kind, ev.payload)
        digest = _chain_digest(prev_hex, body)
        return (
            ev.seq == expected_seq
            and ev.prev_digest == prev_hex
            and ev.digest == digest
            and verify(verify_key, bytes.fromhex(digest), ev.attest)
        )

    def verify_chain(self, verify_key: str | None = None) -> bool:
        vk = verify_key or self._key.verify_key
        prev = GENESIS.hex()
        for i, ev in enumerate(self._events):
            if not self.verify_event(ev, i, prev, vk):
                return False
            prev = ev.digest
        return True

    @classmethod
    def recover(cls, journal_path: Path, executor_key: KeyPair) -> "Trace":
        """Crash recovery (audit M8): rebuild from the append-only journal.

        Two distinguishable cases:
          - a TORN TAIL (last line not newline-terminated / not parseable —
            a crash mid-append of a record that was never committed) is
            discarded, recovery continues at the last committed prefix, and
            the trace is marked torn_tail_discarded
          - corruption of any COMMITTED record (parseable line that fails
            verification, or a torn line that is not last) is
            GVI-JOURNAL-CORRUPT, always
        """
        trace = cls(executor_key, journal_path)
        if not journal_path.exists():
            return trace
        blob = journal_path.read_bytes()
        if not blob:
            return trace
        # Framing rule: a record is COMMITTED only when newline-terminated.
        # A final fragment without a newline is a crash-torn append that was
        # never committed; it is truncated away (fsync'd), recovery continues
        # at the last committed prefix, and the journal is appendable again.
        if blob.endswith(b"\n"):
            committed_blob = blob
        else:
            cut = blob.rfind(b"\n")
            committed_blob = blob[:cut + 1] if cut >= 0 else b""
            trace.torn_tail_discarded = True
            with journal_path.open("wb") as fh:
                fh.write(committed_blob)
                fh.flush()
                os.fsync(fh.fileno())
        lines = committed_blob.split(b"\n")[:-1]  # drop the trailing empty
        prev = GENESIS.hex()
        committed = 0
        for i, raw_line in enumerate(lines):
            if not raw_line.strip():
                continue
            try:
                raw = json.loads(raw_line)
            except json.JSONDecodeError:
                # Every line that reaches this loop WAS newline-terminated,
                # i.e. committed under the framing rule. An unparseable
                # committed record is corruption, never a torn tail.
                raise GVIError(
                    "GVI-JOURNAL-CORRUPT",
                    f"journal line {i} is newline-terminated but unparseable; that is "
                    f"corruption of a committed record, not a torn tail",
                ) from None
            if set(raw.keys()) != _TRACE_LINE_KEYS:
                raise GVIError(
                    "GVI-JOURNAL-CORRUPT",
                    f"journal line {i} has unexpected structure {sorted(raw.keys())}",
                )
            ev = TraceEvent(seq=raw["seq"], kind=raw["kind"], payload=raw["payload"],
                            prev_digest=raw["prev_digest"], digest=raw["digest"],
                            attest=raw["attest"])
            if not cls.verify_event(ev, committed, prev, executor_key.verify_key):
                raise GVIError(
                    "GVI-JOURNAL-CORRUPT",
                    f"journal line {i} failed verification; refusing to resume from "
                    f"a trace that does not prove itself",
                )
            trace._events.append(ev)
            prev = ev.digest
            committed += 1
        return trace


def _eval_pred(pred: dict[str, Any], row: dict[str, Any]) -> bool:
    if "and" in pred:
        return all(_eval_pred(p, row) for p in pred["and"])
    if "or" in pred:
        return any(_eval_pred(p, row) for p in pred["or"])
    if "not" in pred:
        return not _eval_pred(pred["not"], row)
    field, op, value = pred["field"], pred["op"], pred["value"]
    got = row.get(field)
    if op == "==":
        return bool(got == value)
    if op == "!=":
        return bool(got != value)
    if op == "in":
        return bool(got in value)
    if op == "not-in":
        return bool(got not in value)
    if got is None:
        return False
    if op == "<":
        return bool(got < value)
    if op == "<=":
        return bool(got <= value)
    if op == ">":
        return bool(got > value)
    return bool(got >= value)  # ">="


def derive_receipt(
    contract: Any,
    trace: Trace,
    invariants: dict[str, Callable[[list[dict[str, Any]]], bool]],
) -> dict[str, Any]:
    """Deterministic fold: same trace -> byte-identical receipt.
    Unratified by definition; ratification is the signer's job (authority.py)."""
    effect_counts: dict[str, int] = {}
    sums: dict[str, float] = {}
    blocked: list[dict[str, Any]] = []
    outputs: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    applied_digests: set[str] = set()

    for ev in trace.events:
        if ev.kind == "effect-applied":
            p = ev.payload
            effect_counts[p["effect_id"]] = effect_counts.get(p["effect_id"], 0) + 1
            applied_digests.add(p.get("intent_digest", ""))
            for k, v in p.get("fields", {}).items():
                if isinstance(v, (int, float)):
                    sums[k] = sums.get(k, 0.0) + float(v)
        elif ev.kind == "effect-failed":
            failures.append({"effect_id": ev.payload.get("effect_id"),
                             "error": ev.payload.get("error")})
        elif ev.kind == "output":
            # Only independently OBSERVED outputs are verification material.
            # Operator-attested testimony is quarantined (v0.6).
            if "observed_by" in ev.payload:
                outputs.append(ev.payload["fields"])
        elif ev.kind in ("blocked", "refused"):
            blocked.append(ev.payload)

    # A blocked intent that was later approved and applied is RESOLVED, not a
    # permanent stain (counterexample #4 dies here). Only unresolved blocks
    # hold the run in pending-authority.
    blocked_view = [{**b, "resolved": b.get("intent_digest") in applied_digests} for b in blocked]
    unresolved = [b for b in blocked_view if not b["resolved"]]

    # H6: observation cardinality. Vacuous truth is not verification: every
    # effect with applied intents must have at least one observed output.
    observed_effects = {ev.payload["effect_id"] for ev in trace.events
                        if ev.kind == "output" and "observed_by" in ev.payload}
    applied_effects = set(effect_counts.keys())
    unobserved_effects = sorted(applied_effects - observed_effects)

    last_out = outputs[-1] if outputs else {}
    assertion_results: list[dict[str, Any]] = []

    # H7: typed, total verification. A malformed observation is a signed
    # verification FAILURE — never an uncaught exception.
    from .contract import output_field_types
    _TYPE_CHECKS = {
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "string": lambda v: isinstance(v, str),
        "boolean": lambda v: isinstance(v, bool),
        "any": lambda v: True,
    }
    field_types = output_field_types(contract.verify)
    for name, expected in field_types.items():
        if expected == "any" or not outputs:
            continue
        value = last_out.get(name)
        if not _TYPE_CHECKS[expected](value):
            assertion_results.append({
                "assertion": f"type {name}: {expected}",
                "ok": False,
                "error": f"observed value {value!r} is not {expected}",
            })

    for a in contract.verify["assertions"]:
        try:
            if a["type"] == "delta":
                ok = _eval_pred({"field": a["field"], "op": a["op"], "value": a["value"]}, last_out)
                assertion_results.append({"assertion": f"delta {a['field']} {a['op']} {a['value']}", "ok": ok})
            elif a["type"] == "predicate":
                ok = _eval_pred(a["expr"], last_out)
                assertion_results.append({"assertion": "predicate", "ok": ok})
            else:  # invariant
                fn = invariants[a["ref"]]
                assertion_results.append({"assertion": f"invariant {a['ref']}", "ok": bool(fn(outputs))})
        except (TypeError, ValueError, KeyError) as exc:
            assertion_results.append({
                "assertion": a.get("ref") or a.get("field") or a["type"],
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            })

    # N5 (external audit): absence of work must not silently satisfy a
    # contract that declares effects. A sealed run with zero applied effects
    # is many things; 'complete' is not one of them.
    zero_work = not effect_counts

    if failures:
        status = "failed"
    elif unresolved:
        status = "blocked"
    elif unobserved_effects:
        status = "failed"  # H6: applied but unobserved is not complete
    elif zero_work:
        status = "failed"  # N5: vacuous satisfaction is not completion
    elif all(r["ok"] for r in assertion_results):
        status = "complete"
    else:
        status = "failed"
    return {
        "contract": contract.name,
        "nonce": contract.nonce,
        "actor": contract.actor,
        "trace_digest": trace.digest,
        "chain_valid": trace.verify_chain(),
        "effects_applied": dict(sorted(effect_counts.items())),
        "metric_sums": dict(sorted(sums.items())),
        "blocked": blocked_view,
        "failures": failures,
        "unobserved_effects": unobserved_effects,
        "zero_work": zero_work,
        # N4 (external audit): the receipt attests the world AS INDEPENDENTLY
        # OBSERVED at observation time. It does not claim the assertion holds
        # at ratification time; binding observation to an external revision is
        # a deployment property, not something this grammar can see.
        "observation_semantics": "point-in-time",
        "verify": assertion_results,
        "status": status,
        "ratified": False,
    }
