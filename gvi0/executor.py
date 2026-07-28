"""Executor: applies effect instances against a signed contract.

v0.8 — the third audit's invariants, closed:

  C1  the signed contract is pinned by digest; every public transition
      re-verifies it (mutation mid-run is GVI-EXEC-CONTRACT-MUTATED)
  C2  executor identity IS the public key: key id and key material must both
      match a registered principal, checked before any journal or adapter
      is touched (GVI-EXEC-IDENTITY)
  C3  the effect target predicate is enforced, not described: intent fields
      are validated against the declared closure schema and effect.on.where
      is evaluated totally before write-ahead dispatch
  C4  observations seal their prefix: seal() requires the signed observed
      intent set == the applied set per effect, and after run-sealed every
      transition is GVI-EXEC-SEALED — closure is durable, not in-memory
  C5  single-writer lease (owner + expiry, O_EXCL) around the journal, plus
      compare-and-swap on the tail digest inside Trace.append
      (GVI-EXEC-LEASE / GVI-EXEC-FORK)
  H4  approvals bind contract digest + nonce + blocked-event digest +
      expiry + unique id, consumed durably in the trace
  H5  decision time comes from a trusted clock, is monotone, and is
      recorded in the trace; caller time is event time only
  H6  the clock source is part of the trusted boundary: runtime-owned time
      identifies as system:*; an injected clock must identify as test:* and
      is bound into genesis (GVI-EXEC-CLOCK-SOURCE)
  H7  non-finite numbers are refused at admission; canonical encoding
      rejects NaN/Infinity outright (fail-closed comparisons)
  H8  effect.limit is enforced per action
  M10 every attempt reaches exactly one terminal outcome (void included)
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .authority import SignedContract
from .contract import find_shared_principal_key
from .crypto import KeyPair, verify
from .errors import GVIExecError
from .trace import Trace, _eval_pred, canonical
from .typecheck import typecheck


@dataclass(frozen=True)
class Intent:
    """One proposed application of an effect. `at` is EVENT time (caller
    testimony); decisions never trust it."""
    effect_id: str
    fields: dict[str, Any]
    at: float

    def digest(self) -> str:
        return hashlib.sha256(canonical(
            {"effect_id": self.effect_id, "fields": self.fields, "at": self.at}
        )).hexdigest()


@dataclass(frozen=True)
class Approval:
    """Run-bound authority for one blocked intent (v0.7): binds the contract
    digest, the nonce, the exact blocked event, an expiry, and a unique id.
    Single-use is durable in the trace; replay across runs cannot bind."""
    approval_id: str
    contract_digest: str
    nonce: str
    intent_digest: str
    blocked_event_digest: str
    approver: str
    expires_at: float
    signature: str

    def body(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "contract_digest": self.contract_digest,
            "nonce": self.nonce,
            "intent_digest": self.intent_digest,
            "blocked_event_digest": self.blocked_event_digest,
            "approver": self.approver,
            "expires_at": self.expires_at,
        }

    @staticmethod
    def grant(*, intent: Intent, contract_digest: str, nonce: str,
              blocked_event_digest: str, approver: str, key: KeyPair,
              approval_id: str, expires_at: float) -> "Approval":
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)) \
                or not math.isfinite(expires_at):
            raise GVIExecError(
                "GVI-APPROVAL-7",
                "approval expiry must be a finite number; NaN/Infinity fail every "
                "comparison, so an unbounded-by-accident approval is an unbounded approval",
            )
        body = {
            "approval_id": approval_id,
            "contract_digest": contract_digest,
            "nonce": nonce,
            "intent_digest": intent.digest(),
            "blocked_event_digest": blocked_event_digest,
            "approver": approver,
            "expires_at": expires_at,
        }
        return Approval(**body, signature=key.sign(canonical(body)))


def _issued_epoch(signed: SignedContract) -> float:
    iso = signed.contract.raw["issued"].replace("Z", "+00:00")
    return datetime.fromisoformat(iso).timestamp()


def _journal_name(signed: SignedContract) -> str:
    """Filenames derive solely from fixed-length hashes (audit H9). The
    human nonce lives only inside signed content."""
    contract_digest = hashlib.sha256(canonical(signed.contract.raw)).hexdigest()
    nonce_digest = hashlib.sha256(signed.contract.nonce.encode("utf-8")).hexdigest()
    return f"{contract_digest[:16]}-{nonce_digest[:12]}.journal"


def _pred_fields(pred: dict[str, Any]) -> list[str]:
    """Every field name a predicate mentions, recursively (C3 totality)."""
    if "and" in pred:
        return [f for p in pred["and"] for f in _pred_fields(p)]
    if "or" in pred:
        return [f for p in pred["or"] for f in _pred_fields(p)]
    if "not" in pred:
        return _pred_fields(pred["not"])
    return [pred["field"]]


def _safe_number(v: Any) -> float | int | None:
    """Journal-safe echo of a possibly-malformed numeric input: anything the
    grammar refuses is recorded as null, never as a NaN token."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return v


def _numeric_pred_fields(pred: dict[str, Any]) -> list[str]:
    """Fields compared against a numeric literal, recursively (review R1)."""
    if "and" in pred:
        return [f for p in pred["and"] for f in _numeric_pred_fields(p)]
    if "or" in pred:
        return [f for p in pred["or"] for f in _numeric_pred_fields(p)]
    if "not" in pred:
        return _numeric_pred_fields(pred["not"])
    v = pred.get("value")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return [pred["field"]]
    return []


class Executor:
    def __init__(self, signed: SignedContract, executor_key: KeyPair,
                 journal_path: Path, env: Any, executor_id: str,
                 _trace: Trace | None = None, capability_registry: Any = None,
                 adapters: Any = None, clock: Callable[[], float] | None = None,
                 clock_source: str = "system:wall", lease_ttl: float = 30.0) -> None:
        self._signed = signed
        self._contract = signed.contract
        self._env = env
        self._key = executor_key
        self._executor_id = executor_id
        self._journal_path = journal_path
        self._caps = capability_registry
        self._adapters = dict(adapters or {})
        self._clock = clock or time.time
        self._clock_source = clock_source
        self._lease_ttl = float(lease_ttl)
        self._lease_epoch = 0  # set by _claim_lease; the fencing token
        # Two Executor INSTANCES of the same principal are still two writers;
        # the lease binds the instance, not the role.
        self._instance_id = secrets.token_hex(8)
        self._contract_digest = hashlib.sha256(canonical(signed.contract.raw)).hexdigest()
        self.trace = _trace if _trace is not None else Trace(executor_key, journal_path)
        self._applied: list[tuple[Intent, float]] = []  # (intent, decided_at)
        self._last_decided_at = 0.0
        self._sealed = False
        for ev in self.trace.events:
            decided = float(ev.payload.get("decided_at", 0.0))
            self._last_decided_at = max(self._last_decided_at, decided)
            if ev.kind == "effect-applied":
                self._applied.append((
                    Intent(ev.payload["effect_id"], ev.payload["fields"], ev.payload["at"]),
                    decided or float(ev.payload["at"]),
                ))
            elif ev.kind == "run-sealed":
                self._sealed = True  # C4: terminal closure survives recovery

    # --- construction -------------------------------------------------------

    @staticmethod
    def _require_trusted(signed: SignedContract, env: Any) -> None:
        if not signed.verify_signature(env):
            raise GVIExecError(
                "GVI-EXEC-CONTRACT",
                "contract signature invalid at the execution boundary; "
                "authorization protects the document, execution must require it",
            )
        typecheck(signed.contract, env)

    @staticmethod
    def _require_adapters(signed: SignedContract, adapters: Any) -> None:
        missing = [e["id"] for e in signed.contract.effects if e["id"] not in (adapters or {})]
        if missing:
            raise GVIExecError(
                "GVI-EXEC-ADAPTER",
                f"no effect adapter registered for {missing}; the Executor executes "
                f"real effects, it does not narrate them",
            )

    @staticmethod
    def _resolve_executor(env: Any, executor_key: KeyPair) -> str:
        """C2: identity IS the public key. A matching key id with different key
        material is impersonation — fail loud before any journal exists."""
        for pid, pk in env.principals.items():
            if pk.key_id == executor_key.key_id:
                if pk.verify_key != executor_key.verify_key:
                    raise GVIExecError(
                        "GVI-EXEC-IDENTITY",
                        f"key id '{executor_key.key_id}' is registered to principal "
                        f"'{pid}' but the presented public key does not match the "
                        f"registered one; the label is metadata, the key is the identity",
                    )
                return pid
        raise GVIExecError(
            "GVI-EXEC-IDENTITY",
            f"executor key '{executor_key.key_id}' is not a registered principal; "
            f"the runtime does not run as a stranger",
        )

    @staticmethod
    def _resolve_clock(clock: Callable[[], float] | None,
                       clock_source: str | None) -> tuple[Callable[[], float], str]:
        """H6: time authority is part of the trusted runtime boundary, not
        request-scoped input. Runtime-owned time identifies as system:*; an
        injected clock is a test harness and must say so."""
        if clock is None:
            if clock_source is not None and not (
                    isinstance(clock_source, str) and clock_source.startswith("system:")):
                raise GVIExecError(
                    "GVI-EXEC-CLOCK-SOURCE",
                    "a runtime-owned clock reports itself as 'system:*'; refusing an "
                    "anonymous time authority",
                )
            return time.time, clock_source or "system:wall"
        if not isinstance(clock_source, str) or not clock_source.startswith("test:"):
            raise GVIExecError(
                "GVI-EXEC-CLOCK-SOURCE",
                "an injected clock is test-harness authority and must identify as "
                "'test:*'; no production run may inherit caller-chosen time",
            )
        return clock, clock_source

    def _require_separation(self) -> None:
        forbidden = {self._contract.actor, self._contract.authority["signer"],
                     self._env.operator}
        esc = self._contract.authority.get("escalate")
        if esc:
            forbidden.add(esc["to"])
        if self._executor_id in forbidden:
            raise GVIExecError(
                "GVI-EXEC-SEPARATION",
                f"executor '{self._executor_id}' collides with a trust principal "
                f"{sorted(forbidden)}; the one who runs is not the one who authorizes",
            )
        for pid, pk in self._env.principals.items():
            if pid != self._executor_id and pk.verify_key == self._key.verify_key:
                raise GVIExecError(
                    "GVI-EXEC-SEPARATION",
                    f"executor shares public-key material with principal '{pid}'; "
                    f"separation by label is fictional — the key is the identity",
                )
        shared = find_shared_principal_key(self._env)
        if shared is not None:
            raise GVIExecError(
                "GVI-EXEC-SEPARATION",
                f"principals '{shared[0]}' and '{shared[1]}' share public-key "
                f"material; this runtime does not execute inside a topology whose "
                f"roles are one key wearing many names",
            )

    # N3 (external audit): caller-chosen time is not hidden behind a naming
    # convention — the PRODUCTION constructors take no clock at all. Injected
    # clocks exist only in the test-harness constructors, whose names say so.
    @classmethod
    def start(cls, signed: SignedContract, executor_key: KeyPair,
              journal_dir: Path, env: Any,
              capability_registry: Any = None, adapters: Any = None,
              lease_ttl: float = 30.0) -> "Executor":
        """Production construction. Time authority is the runtime's own system
        clock (system:wall); there is no parameter that could say otherwise."""
        return cls._start_impl(signed, executor_key, journal_dir, env,
                               capability_registry, adapters, None, None, lease_ttl)

    @classmethod
    def start_test(cls, signed: SignedContract, executor_key: KeyPair,
                   journal_dir: Path, env: Any, *,
                   clock: Callable[[], float], clock_source: str,
                   capability_registry: Any = None, adapters: Any = None,
                   lease_ttl: float = 30.0) -> "Executor":
        """TEST HARNESS ONLY: caller-chosen time, bound into genesis as test:*.
        If this constructor runs in production, that is the incident report."""
        return cls._start_impl(signed, executor_key, journal_dir, env,
                               capability_registry, adapters, clock, clock_source, lease_ttl)

    @classmethod
    def _start_impl(cls, signed: SignedContract, executor_key: KeyPair,
                    journal_dir: Path, env: Any,
                    capability_registry: Any, adapters: Any,
                    clock: Callable[[], float] | None,
                    clock_source: str | None,
                    lease_ttl: float) -> "Executor":
        cls._require_trusted(signed, env)
        cls._require_adapters(signed, adapters)
        executor_id = cls._resolve_executor(env, executor_key)  # C2: before journal/adapters
        clock_fn, clock_src = cls._resolve_clock(clock, clock_source)
        path = journal_dir / _journal_name(signed)
        if path.exists():
            raise GVIExecError(
                "GVI-EXEC-REPLAY",
                f"journal '{path.name}' already exists; a signed contract executes once. "
                f"Use Executor.resume() to continue that run",
            )
        ex = cls(signed, executor_key, path, env, executor_id,
                 capability_registry=capability_registry, adapters=adapters,
                 clock=clock_fn, clock_source=clock_src, lease_ttl=lease_ttl)
        ex._require_separation()
        ex._claim_lease()  # C5: before the first journal write
        try:
            ex._require_boundaries_intact(ex._now())
            # Genesis binds this run to its executor identity (C2) and its
            # time authority (H6).
            ex.trace.append("run-started", {
                "contract": signed.contract.name,
                "nonce": signed.contract.nonce,
                "contract_digest": ex._contract_digest,
                "signer": signed.signer,
                "executor": executor_id,
                "executor_key_id": executor_key.key_id,
                "clock_source": clock_src,
                "decided_at": ex._last_decided_at,
            })
        except Exception:
            ex.close()  # a run that never started must not hold the journal
            raise
        return ex

    @classmethod
    def resume(cls, signed: SignedContract, executor_key: KeyPair,
               journal_dir: Path, env: Any,
               capability_registry: Any = None, adapters: Any = None,
               lease_ttl: float = 30.0) -> "Executor":
        """Production resumption under the runtime's own system clock."""
        return cls._resume_impl(signed, executor_key, journal_dir, env,
                                capability_registry, adapters, None, None, lease_ttl)

    @classmethod
    def resume_test(cls, signed: SignedContract, executor_key: KeyPair,
                    journal_dir: Path, env: Any, *,
                    clock: Callable[[], float], clock_source: str,
                    capability_registry: Any = None, adapters: Any = None,
                    lease_ttl: float = 30.0) -> "Executor":
        """TEST HARNESS ONLY: caller-chosen time. See start_test."""
        return cls._resume_impl(signed, executor_key, journal_dir, env,
                                capability_registry, adapters, clock, clock_source, lease_ttl)

    @classmethod
    def _resume_impl(cls, signed: SignedContract, executor_key: KeyPair,
                     journal_dir: Path, env: Any,
                     capability_registry: Any, adapters: Any,
                     clock: Callable[[], float] | None,
                     clock_source: str | None,
                     lease_ttl: float) -> "Executor":
        cls._require_trusted(signed, env)
        cls._require_adapters(signed, adapters)
        executor_id = cls._resolve_executor(env, executor_key)
        clock_fn, clock_src = cls._resolve_clock(clock, clock_source)
        path = journal_dir / _journal_name(signed)
        trace = Trace.recover(path, executor_key)  # raises GVI-JOURNAL-CORRUPT on forgery
        ex = cls(signed, executor_key, path, env, executor_id, _trace=trace,
                 capability_registry=capability_registry, adapters=adapters,
                 clock=clock_fn, clock_source=clock_src, lease_ttl=lease_ttl)
        ex._require_separation()
        genesis = trace.events[0] if trace.events else None
        if genesis is None or genesis.kind != "run-started" or \
                genesis.payload.get("executor") != executor_id:
            raise GVIExecError(
                "GVI-EXEC-IDENTITY",
                "journal genesis does not bind this executor; refusing to wear another "
                "run's identity",
            )
        # R6: the journal must be born from THIS exact signed contract — the
        # truncated-hash filename is a convenience, not the binding.
        if (genesis.payload.get("contract") != signed.contract.name
                or genesis.payload.get("nonce") != signed.contract.nonce
                or genesis.payload.get("contract_digest") != ex._contract_digest
                or genesis.payload.get("signer") != signed.signer):
            raise GVIExecError(
                "GVI-EXEC-CONTRACT",
                "journal genesis binds a different signed contract; refusing to "
                "resume a run this document never authorized",
            )
        if genesis.payload.get("clock_source") != clock_src:
            raise GVIExecError(
                "GVI-EXEC-CLOCK-SOURCE",
                f"run was born under clock source "
                f"'{genesis.payload.get('clock_source')}', not '{clock_src}'; time "
                f"authority does not change mid-run",
            )
        ex._claim_lease()  # C5: before reconcile, which appends
        try:
            ex._require_boundaries_intact(ex._now())
            ex._reconcile_orphan_attempts()
        except Exception:
            ex.close()  # a resumption that failed holds no claim
            raise
        return ex

    # --- trust invariants ----------------------------------------------------

    def _check_immutable(self) -> None:
        """C1: the authorized bytes, at every transition. Mutation after start
        is not a policy issue; it is execution of a forged contract."""
        current = hashlib.sha256(canonical(self._contract.raw)).hexdigest()
        if current != self._contract_digest:
            raise GVIExecError(
                "GVI-EXEC-CONTRACT-MUTATED",
                "contract bytes changed after start; this executor is pinned to the "
                "authorized digest and will not run a mutated document",
            )

    def _require_not_sealed(self) -> None:
        """C4: terminal closure is terminal."""
        if self._sealed:
            raise GVIExecError(
                "GVI-EXEC-SEALED",
                "run is sealed; no intent, approval, or observation may follow "
                "run-sealed — closure that can be reopened is not closure",
            )

    def _now(self) -> float:
        """H5: authoritative decision time from the trusted clock, monotone."""
        t = float(self._clock())
        if t < self._last_decided_at:
            raise GVIExecError(
                "GVI-EXEC-CLOCK",
                f"clock moved backwards ({t} < {self._last_decided_at}); decision time "
                f"must be monotone or every window is negotiable",
            )
        self._last_decided_at = t
        return t

    # --- single-writer lease (C5) --------------------------------------------

    @property
    def _lease_path(self) -> Path:
        return self._journal_path.with_name(self._journal_path.name + ".lock")

    def _write_lease(self, payload: dict[str, Any]) -> None:
        """Atomic lease rewrite (review R5): temp file + fsync + os.replace.
        A crash mid-renewal must never leave a truncated lease behind."""
        tmp = self._lease_path.with_name(
            f"{self._lease_path.name}.{self._instance_id}.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, sort_keys=True, allow_nan=False))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._lease_path)

    def _claim_lease(self) -> None:
        """Durable single-writer claim: owner identity + expiry + fencing
        EPOCH, created atomically (O_EXCL). A live lease is GVI-EXEC-LEASE;
        an expired lease belongs to the dead and is broken, incrementing the
        epoch — the fencing token the world uses to reject stale writers
        (audit N1). Trace.append's digest CAS is the journal-side backstop."""
        now = float(self._clock())
        epoch = 1
        if self._lease_path.exists():
            try:
                existing = json.loads(self._lease_path.read_text(encoding="utf-8"))
                expires = float(existing.get("expires_at", 0.0))
                holder = existing.get("owner")
                epoch = int(existing.get("epoch", 0)) + 1
            except (json.JSONDecodeError, OSError, ValueError, AttributeError):
                expires, holder = 0.0, None
            if expires >= now:
                raise GVIExecError(
                    "GVI-EXEC-LEASE",
                    f"journal lease held by '{holder}' until {expires}; a second "
                    f"writer is a fork, and a fork is not a run",
                )
            try:
                self._lease_path.unlink()  # expired or unreadable: the dead yield
            except FileNotFoundError:
                pass
        payload = {
            "owner": self._executor_id,
            "owner_key_id": self._key.key_id,
            "instance": self._instance_id,
            "epoch": epoch,
            "acquired_at": now,
            "expires_at": now + self._lease_ttl,
        }
        try:
            fd = os.open(str(self._lease_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise GVIExecError(
                "GVI-EXEC-LEASE",
                "journal lease claimed by a competing writer in the same instant; "
                "single-writer is the rule, not the convention",
            ) from None
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, sort_keys=True, allow_nan=False))
            fh.flush()
            os.fsync(fh.fileno())
        self._lease_epoch = epoch

    def _renew_lease(self) -> None:
        """The living hold their claim: every public transition extends the
        expiry. A lease that vanished or changed hands mid-run means a
        competitor reclaimed it — fail loud and let the CAS arbitrate."""
        try:
            existing = json.loads(self._lease_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            raise GVIExecError(
                "GVI-EXEC-LEASE",
                "journal lease lost mid-run; refusing to write without a claim",
            ) from None
        if existing.get("owner") != self._executor_id or \
                existing.get("owner_key_id") != self._key.key_id or \
                existing.get("instance") != self._instance_id:
            raise GVIExecError(
                "GVI-EXEC-LEASE",
                f"journal lease now belongs to another writer instance "
                f"('{existing.get('owner')}'); this writer was displaced and will "
                f"not append another event",
            )
        now = float(self._clock())
        payload = {
            "owner": self._executor_id,
            "owner_key_id": self._key.key_id,
            "instance": self._instance_id,
            "epoch": self._lease_epoch,
            "acquired_at": existing.get("acquired_at", now),
            "expires_at": now + self._lease_ttl,
        }
        self._write_lease(payload)

    def close(self) -> None:
        """Release the lease (only if it is still ours). Idempotent."""
        try:
            existing = json.loads(self._lease_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return
        if existing.get("owner") == self._executor_id and \
                existing.get("owner_key_id") == self._key.key_id and \
                existing.get("instance") == self._instance_id:
            try:
                self._lease_path.unlink()
            except FileNotFoundError:
                pass

    def __enter__(self) -> "Executor":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # --- grammar lookups ------------------------------------------------------

    def _effect(self, effect_id: str) -> dict[str, Any]:
        for e in self._contract.effects:
            if e["id"] == effect_id:
                return e
        raise GVIExecError("GVI-EXEC-1", f"no effect '{effect_id}' in contract")

    def _closure_fields(self, effect: dict[str, Any]) -> set[str] | None:
        ref = effect["on"]["closure"]
        for c in self._contract.scope["closures"]:
            if c["ref"] == ref:
                return {f if isinstance(f, str) else f.get("name") for f in c["fields"]}
        return None

    def _numeric_fields(self, effect: dict[str, Any]) -> set[str]:
        """Fields the grammar itself uses numerically (review R1): sum-bound
        fields, the limit field, and predicate fields compared against a
        numeric literal. A caller-controlled value in one of these MUST be a
        finite non-bool number, or every downstream comparison is raw Python
        semantics outside the error taxonomy."""
        numeric: set[str] = set()
        for b in self._contract.bounds:
            if b["metric"] == "sum" and b.get("field"):
                numeric.add(b["field"])
        if "limit" in effect:
            numeric.add(effect["limit"]["field"])
        where = effect["on"].get("where")
        if where is not None:
            numeric.update(_numeric_pred_fields(where))
        esc = self._contract.authority.get("escalate")
        if esc is not None:
            numeric.update(_numeric_pred_fields(esc["when"]))
        return numeric

    def _admission_refusal(self, effect: dict[str, Any], intent: Intent) -> str | None:
        """Total input validation BEFORE digest or dispatch (audits C3, H7,
        review R1). Returns a stable refusal reason, or None when the intent
        is admissible. Input we would not sign is input we will not even hash."""
        if isinstance(intent.at, bool) or not isinstance(intent.at, (int, float)) \
                or not math.isfinite(intent.at):
            return "non-finite-number"
        for v in intent.fields.values():
            if v is None or isinstance(v, (bool, int, str)):
                continue
            if isinstance(v, float):
                if not math.isfinite(v):
                    return "non-finite-number"
                continue
            return "unsupported-field-type"
        declared = self._closure_fields(effect)
        if declared is not None:
            if any(k not in declared for k in intent.fields):
                return "undeclared-field"
        for f in self._numeric_fields(effect):
            if f in intent.fields:
                v = intent.fields[f]
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    return "non-numeric-field"
        where = effect["on"].get("where")
        if where is not None:
            if any(f not in intent.fields for f in _pred_fields(where)):
                return "missing-field"
            try:
                holds = _eval_pred(where, intent.fields)
            except TypeError:
                holds = False  # a malformed comparison is not a satisfied predicate
            if not holds:
                return "target-predicate"
        esc = self._contract.authority.get("escalate")
        if esc is not None:
            try:
                _eval_pred(esc["when"], intent.fields)
            except TypeError:
                return "escalation-predicate"  # the authority boundary must
                # be decidable, totally, or there is no boundary
        return None

    def _check_ttl(self, decided_at: float) -> bool:
        issued = _issued_epoch(self._signed)
        ttl = self._contract.raw["ttl_seconds"]
        return issued <= decided_at <= issued + ttl

    def _check_escalation(self, intent: Intent) -> bool:
        esc = self._contract.authority.get("escalate")
        return bool(esc) and _eval_pred(esc["when"], intent.fields)

    def _check_bounds(self, intent: Intent, decided_at: float) -> None:
        for b in self._contract.bounds:
            per = b["per"]
            if per == "action":
                window: list[tuple[Intent, float]] = [(intent, decided_at)]
            else:
                window = [(i, d) for i, d in self._applied if decided_at - d < per]
                window.append((intent, decided_at))
            metric = b["metric"]
            if metric == "count":
                value = float(len(window))
            elif metric == "sum":
                value = sum(float(i.fields.get(b["field"], 0)) for i, _ in window)
            else:  # distinct
                value = float(len({i.fields.get(b["field"]) for i, _ in window}))
            if value > b["max"]:
                raise GVIExecError(
                    "GVI-EXEC-BOUND",
                    f"bound violated: {metric}"
                    + (f"({b['field']})" if b.get("field") else "")
                    + f" would reach {value} > max {b['max']} per "
                    + (f"{per}s" if per != "action" else "action")
                    + "; composition of individually-permitted actions is still a violation",
                )

    def _boundary_compromised(self, effect: dict[str, Any], decided_at: float) -> bool:
        if self._caps is None or effect["class"] != "irreversible":
            return False
        boundary = effect.get("prevention_boundary")
        if not boundary:
            return True
        return bool(self._caps.holds(self._env.operator, boundary, decided_at))

    def _require_boundaries_intact(self, decided_at: float) -> None:
        for e in self._contract.effects:
            if self._boundary_compromised(e, decided_at):
                raise GVIExecError(
                    "GVI-EXEC-BOUNDARY",
                    f"operator now holds prevention boundary '{e['prevention_boundary']}' "
                    f"of irreversible effect '{e['id']}'; the contract was signed against a "
                    f"topology that no longer exists",
                )

    # --- dispatch --------------------------------------------------------------

    def _apply_checked(self, intent: Intent, decided_at: float,
                       approved_intent_digest: str | None = None) -> str:
        self._check_bounds(intent, decided_at)
        effect = self._effect(intent.effect_id)
        adapter = self._adapters[intent.effect_id]
        attempt: dict[str, Any] = {
            "effect_id": intent.effect_id,
            "fields": intent.fields,
            "at": intent.at,
            "decided_at": decided_at,
            "intent_digest": intent.digest(),
        }
        if approved_intent_digest is not None:
            attempt["approved_intent_digest"] = approved_intent_digest
        self.trace.append("effect-attempt", attempt)
        # Heartbeat around the dispatch (review R2): the lease must outlive
        # the effect, and ownership is re-validated before the outcome is
        # journaled. The fencing token lets the WORLD reject a displaced
        # writer's mutation — the lease alone cannot (audit N1).
        self._renew_lease()
        try:
            result = adapter.execute(effect, intent, fencing_token=self._lease_epoch)
        except Exception as exc:
            self.trace.append("effect-failed", {**attempt, "error": f"{type(exc).__name__}: {exc}"})
            raise GVIExecError(
                "GVI-EXEC-EFFECT",
                f"adapter for '{intent.effect_id}' raised; the failure is journaled, not hidden",
            ) from exc
        self._renew_lease()
        if not result.get("ok"):
            error = result.get("error", "unknown")
            self.trace.append("effect-failed", {**attempt, "error": error})
            raise GVIExecError("GVI-EXEC-EFFECT",
                               f"adapter refused effect '{intent.effect_id}': {error}")
        self._applied.append((intent, decided_at))
        self.trace.append("effect-applied", {
            **attempt,
            "evidence": result.get("evidence", {}),
            "executed_by": adapter.principal,
        })
        return "applied"

    def _reconcile_orphan_attempts(self) -> None:
        terminal = {"effect-applied", "effect-failed", "effect-void"}  # M10
        resolved = {ev.payload.get("intent_digest") for ev in self.trace.events
                    if ev.kind in terminal}
        orphans = [ev for ev in self.trace.events
                   if ev.kind == "effect-attempt" and ev.payload.get("intent_digest") not in resolved]
        for ev in orphans:
            p = ev.payload
            intent = Intent(p["effect_id"], p["fields"], p["at"])
            adapter = self._adapters.get(intent.effect_id)
            if adapter is None:
                raise GVIExecError(
                    "GVI-EXEC-AMBIGUOUS",
                    f"orphan attempt {p.get('intent_digest')} has no adapter to reconcile with; "
                    f"the run cannot proceed on a guess",
                )
            verdict = adapter.reconcile(intent, fencing_token=self._lease_epoch)
            decided = self._now()
            if verdict == "applied":
                self._applied.append((intent, decided))
                self.trace.append("effect-applied", {
                    **p, "decided_at": decided,
                    "evidence": {"reconciled_after_crash": True},
                    "executed_by": adapter.principal,
                })
            elif verdict == "not-applied":
                self.trace.append("effect-void", {**p, "decided_at": decided,
                                                  "reason": "reconcile:not-applied"})
            else:
                raise GVIExecError(
                    "GVI-EXEC-AMBIGUOUS",
                    f"adapter returned unknown reconcile verdict {verdict!r}; refusing to guess",
                )

    def _already_applied(self, digest: str) -> bool:
        return any(ev.kind == "effect-applied" and ev.payload.get("intent_digest") == digest
                   for ev in self.trace.events)

    # --- public API --------------------------------------------------------------

    def apply(self, intent: Intent) -> str:
        """'applied' | 'duplicate' | 'blocked' | 'refused'. Bounds violations
        and adapter failures raise (fail loud)."""
        self._check_immutable()
        self._require_not_sealed()
        self._renew_lease()
        effect = self._effect(intent.effect_id)
        decided = self._now()

        # C3/H7: admission precedes the digest — input we would not sign is
        # input we will not even hash.
        reason = self._admission_refusal(effect, intent)
        if reason is not None:
            self.trace.append("refused", {
                "effect_id": intent.effect_id, "reason": reason,
                "at": _safe_number(intent.at), "decided_at": decided})
            return "refused"
        digest = intent.digest()

        if self._already_applied(digest):
            self.trace.append("effect-duplicate", {
                "effect_id": intent.effect_id, "intent_digest": digest,
                "at": intent.at, "decided_at": decided})
            return "duplicate"

        if "limit" in effect:
            lim = effect["limit"]
            val = intent.fields.get(lim["field"])
            if isinstance(val, bool) or not isinstance(val, (int, float)) or val > lim["max"]:
                self.trace.append("refused", {
                    "effect_id": intent.effect_id, "reason": "effect-limit-exceeded",
                    "at": intent.at, "decided_at": decided, "intent_digest": digest})
                return "refused"

        if self._boundary_compromised(effect, decided):
            self.trace.append("refused", {
                "effect_id": intent.effect_id, "reason": "prevention-boundary-compromised",
                "at": intent.at, "decided_at": decided, "intent_digest": digest})
            return "refused"

        if not self._check_ttl(decided):
            self.trace.append("refused", {
                "effect_id": intent.effect_id, "reason": "ttl-expired",
                "at": intent.at, "decided_at": decided, "intent_digest": digest})
            return "refused"

        if self._check_escalation(intent):
            self.trace.append("blocked", {
                "effect_id": intent.effect_id, "reason": "escalation",
                "escalate_to": self._contract.authority["escalate"]["to"],
                "fields": intent.fields, "at": intent.at,
                "decided_at": decided, "intent_digest": digest})
            return "blocked"

        return self._apply_checked(intent, decided)

    def blocked_event_digest(self, intent: Intent) -> str:
        """The trace digest of THIS intent's blocked event — required to mint
        a run-bound approval."""
        digest = intent.digest()
        for ev in self.trace.events:
            if ev.kind == "blocked" and ev.payload.get("intent_digest") == digest:
                return ev.digest
        raise GVIExecError("GVI-APPROVAL-4b", "intent was never blocked in this run")

    def approve_blocked(self, intent: Intent, approval: Approval) -> str:
        """Resume a blocked intent with run-bound signed authority (H4)."""
        self._check_immutable()
        self._require_not_sealed()
        self._renew_lease()
        effect = self._effect(intent.effect_id)
        decided = self._now()
        digest = intent.digest()

        reason = self._admission_refusal(effect, intent)
        if reason is not None:
            raise GVIExecError(
                "GVI-EXEC-ADMISSION",
                f"approved intent fails admission ('{reason}'); authority cannot "
                f"resurrect input the grammar refuses",
            )
        if isinstance(approval.expires_at, bool) \
                or not isinstance(approval.expires_at, (int, float)) \
                or not math.isfinite(approval.expires_at):
            raise GVIExecError(
                "GVI-APPROVAL-7",
                "approval expiry is not a finite number; a comparison that cannot "
                "be evaluated is an expiry that fails open",
            )

        if not self._check_escalation(intent):
            raise GVIExecError("GVI-APPROVAL-4a",
                               "intent does not match the escalation predicate")
        blocked_digest = None
        for ev in self.trace.events:
            if ev.kind == "blocked" and ev.payload.get("intent_digest") == digest:
                blocked_digest = ev.digest
        if blocked_digest is None:
            raise GVIExecError("GVI-APPROVAL-4b",
                               "intent was never blocked in this run; there is nothing to approve")
        if any(ev.kind == "effect-applied"
               and ev.payload.get("approved_intent_digest") == digest
               for ev in self.trace.events):
            raise GVIExecError("GVI-APPROVAL-5",
                               "approval already consumed; authority at the policy edge is single-use")
        if any(ev.kind == "approval-consumed"
               and ev.payload.get("approval_id") == approval.approval_id
               for ev in self.trace.events):
            raise GVIExecError("GVI-APPROVAL-5",
                               f"approval id '{approval.approval_id}' already consumed")

        expected_approver = self._contract.authority["escalate"]["to"]
        if approval.approver != expected_approver:
            raise GVIExecError(
                "GVI-APPROVAL-1",
                f"approval from '{approval.approver}' but escalation target is '{expected_approver}'")
        if approval.contract_digest != self._contract_digest or approval.nonce != self._contract.nonce:
            raise GVIExecError(
                "GVI-APPROVAL-6",
                "approval is bound to a different contract or run; authority does not travel")
        if approval.intent_digest != digest:
            raise GVIExecError("GVI-APPROVAL-2",
                               "approval does not bind to this intent; authority is not transferable")
        if approval.blocked_event_digest != blocked_digest:
            raise GVIExecError("GVI-APPROVAL-6",
                               "approval does not bind to this run's blocked event")
        if decided > approval.expires_at:
            raise GVIExecError("GVI-APPROVAL-7", "approval expired before decision time")
        principal = self._env.principals.get(expected_approver)
        if principal is None or not verify(principal.verify_key,
                                           canonical(approval.body()), approval.signature):
            raise GVIExecError("GVI-APPROVAL-3", "approval signature invalid")
        if not self._check_ttl(decided):
            raise GVIExecError("GVI-EXEC-TTL", "decision time is outside the contract's window")
        if self._boundary_compromised(effect, decided):
            raise GVIExecError("GVI-EXEC-BOUNDARY",
                               "prevention boundary compromised; no approval survives a collapsed topology")

        result = self._apply_checked(intent, decided, approved_intent_digest=digest)
        self.trace.append("approval-consumed", {
            "approval_id": approval.approval_id,
            "approval_digest": hashlib.sha256(canonical(approval.body())).hexdigest(),
            "approver": approval.approver,
            "decided_at": decided,
        })
        return result

    def observe(self) -> None:
        """C3(v0.7): independent, authenticated observation. The observer is a
        registered principal, distinct from the executor, and SIGNS the
        observation bound to contract + run + effect + intent set."""
        self._check_immutable()
        self._require_not_sealed()
        self._renew_lease()
        for e in self._contract.effects:
            intents = [i for i, _ in self._applied if i.effect_id == e["id"]]
            if not intents:
                continue
            adapter = self._adapters[e["id"]]
            observer = getattr(adapter, "principal", None)
            if observer not in self._env.principals:
                raise GVIExecError(
                    "GVI-EXEC-OBSERVER",
                    f"observer '{observer}' is not a registered principal; unauthenticated "
                    f"observation is testimony",
                )
            if observer == self._executor_id:
                raise GVIExecError(
                    "GVI-EXEC-SEPARATION",
                    "observer and executor are the same principal; independence claimed "
                    "is independence refused",
                )
            fields = adapter.observe(e, intents, fencing_token=self._lease_epoch)
            decided = self._now()
            observation = {
                "contract_digest": self._contract_digest,
                "nonce": self._contract.nonce,
                "effect_id": e["id"],
                "intent_digests": sorted(i.digest() for i in intents),
                "fields": fields,
                "observed_by": observer,
                "decided_at": decided,
            }
            sig = adapter.sign_observation(canonical(observation))
            self.trace.append("output", {**observation, "observation_sig": sig})

    def seal(self) -> None:
        """C4: terminal closure. Seal is permitted only when, for every effect,
        the LATEST signed observation covers exactly the applied intent set —
        a stale observation does not seal later effects. After run-sealed,
        every transition raises GVI-EXEC-SEALED, and the closure survives
        recovery because it lives in the journal, not in memory."""
        self._check_immutable()
        self._require_not_sealed()
        self._renew_lease()
        decided = self._now()
        for e in self._contract.effects:
            applied = sorted(i.digest() for i, _ in self._applied if i.effect_id == e["id"])
            if not applied:
                continue
            observed: list[str] | None = None
            for ev in self.trace.events:
                if ev.kind == "output" and "observed_by" in ev.payload \
                        and ev.payload.get("effect_id") == e["id"]:
                    observed = ev.payload.get("intent_digests")
            if observed is None or sorted(observed) != applied:
                raise GVIExecError(
                    "GVI-EXEC-UNOBSERVED",
                    f"effect '{e['id']}' has {len(applied)} applied intents but the "
                    f"latest observation covers "
                    f"{0 if observed is None else len(observed)}; refusing to seal "
                    f"a run whose evidence is behind its effects",
                )
        self.trace.append("run-sealed", {
            "contract_digest": self._contract_digest,
            "nonce": self._contract.nonce,
            "sealed_prefix_digest": self.trace.digest,
            "decided_at": decided,
        })
        self._sealed = True

    def record_output(self, fields: dict[str, Any]) -> None:
        """Caller-supplied output. Advisory only: quarantined from
        verification. A run completes on observation, not testimony."""
        self._check_immutable()
        self._require_not_sealed()
        self._renew_lease()
        self.trace.append("output", {
            "fields": fields,
            "provenance": "operator-attested",
            "warning": "advisory; excluded from verification",
            "decided_at": self._now(),
        })
