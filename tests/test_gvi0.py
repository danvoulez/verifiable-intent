"""GVI-0 proof suite, v0.9: the audit's invariants, each with a named proof.

Layers: grammar (T1-T5) · authority (§3.1) · escalation/approvals · time ·
replay · crash recovery · ratification (§3.3) · dynamic T2 · surface ·
real effects (v0.6) · audit invariants (v0.7) · binding/closure/writers/
time-authority/numeric-totality/torn-recovery (v0.8) · fencing/key-material/
production-constructors/zero-work (v0.9, fused internal+external review).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from gvi0 import (
    Approval,
    Environment,
    Executor,
    GrantRegistry,
    Intent,
    PrincipalKey,
    SimulatedLedger,
    State,
    authorize,
    derive_receipt,
    derive_state,
    generate,
    grant_capability,
    parse_contract,
    ratify_receipt,
    typecheck,
    verify_ratification,
)
from gvi0.errors import GVIError
from gvi0.trace import canonical

EXAMPLE = Path(__file__).parent.parent / "examples" / "reconcile-payments.json"
SURFACE_EXAMPLE = Path(__file__).parent.parent / "examples" / "reconcile-payments.gvi"

# Principals: key material exists only where the role needs it.
EXEC_KEY = generate("key-executor")
SIGNER_KEY = generate("key-policy-engine")
CFO_KEY = generate("key-cfo")
OPERATOR_KEY = generate("key-operator")
CAP_KEY = generate("key-capability-authority")
OBSERVER_KEY = generate("key-ledger-observer")

INVARIANTS = {"ledger-balanced": lambda outputs: all(o.get("balanced") for o in outputs)}

ISSUED_EPOCH = datetime.fromisoformat("2026-07-28T00:00:00+00:00").timestamp()
T0 = ISSUED_EPOCH + 60  # inside the 4h TTL window


class Clock:
    """Injectable trusted clock (H5). Authoritative, monotone by test design."""

    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def set(self, t: float) -> None:
        self.t = t

    def tick(self, dt: float = 1.0) -> None:
        self.t += dt


def load_example() -> dict:
    return json.loads(EXAMPLE.read_text())


def make_env(**overrides) -> Environment:
    base = dict(
        closures=frozenset({"ledger/daily"}),
        invariants=frozenset({"ledger-balanced"}),
        operator="operator-1",
        operator_capabilities=frozenset({"ledger:write"}),
        operator_reachable_key_ids=frozenset({"key-operator"}),
        principals={
            "policy-engine": PrincipalKey(SIGNER_KEY.key_id, SIGNER_KEY.verify_key),
            "executor-1": PrincipalKey(EXEC_KEY.key_id, EXEC_KEY.verify_key),
            "cfo": PrincipalKey(CFO_KEY.key_id, CFO_KEY.verify_key),
            "capability-authority": PrincipalKey(CAP_KEY.key_id, CAP_KEY.verify_key),
            "ledger-observer": PrincipalKey(OBSERVER_KEY.key_id, OBSERVER_KEY.verify_key),
        },
    )
    base.update(overrides)
    return Environment(**base)


def make_ledger(n: int) -> SimulatedLedger:
    return SimulatedLedger(n, observer_key=OBSERVER_KEY)


def signed_example(env=None):
    env = env or make_env()
    c = typecheck(parse_contract(load_example()), env)
    return authorize(c, env, SIGNER_KEY)


def start_executor(tmp_path, env=None, signed=None, ledger=None, clock=None):
    return Executor.start_test(signed or signed_example(env), EXEC_KEY, tmp_path, env or make_env(),
                          adapters={"fix-mismatch": ledger or make_ledger(10_000)},
                          clock=clock or Clock(T0), clock_source="test:clock")


def contract_digest(signed) -> str:
    return hashlib.sha256(canonical(signed.contract.raw)).hexdigest()


def make_approval(ex, signed, intent, approver="cfo", key=CFO_KEY,
                  approval_id="ap-1", expires_at=None, blocked_digest=None):
    return Approval.grant(
        intent=intent,
        contract_digest=contract_digest(signed),
        nonce=signed.contract.nonce,
        blocked_event_digest=blocked_digest or ex.blocked_event_digest(intent),
        approver=approver,
        key=key,
        approval_id=approval_id,
        expires_at=expires_at if expires_at is not None else T0 + 3600,
    )


# --- the happy path ---------------------------------------------------------

def test_worked_example_end_to_end_ratified(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(2)}, clock=Clock(T0), clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch", {"amount": 120.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"
    assert ex.apply(Intent("fix-mismatch", {"amount": 80.0, "counterparty": "globex", "drift": 5}, T0 + 10)) == "applied"
    ex.observe()
    ex.seal()
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["status"] == "complete"
    assert receipt["ratified"] is True
    assert receipt["effects_applied"] == {"fix-mismatch": 2}
    assert receipt["metric_sums"]["amount"] == 200.0
    assert verify_ratification(receipt, env)
    assert signed.verify_signature(env)
    assert derive_state(ex.trace, receipt) == State.COMPLETE


def test_receipt_is_deterministic(tmp_path):
    receipts = []
    for sub in ("a", "b"):
        ex = start_executor(tmp_path / sub, ledger=make_ledger(1))
        ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
        ex.observe()
        receipts.append(derive_receipt(ex._contract, ex.trace, INVARIANTS))
    assert receipts[0] == receipts[1]


# --- T1 ---------------------------------------------------------------------

def test_t1_effect_outside_scope_rejected():
    raw = load_example()
    raw["effects"][0]["on"]["closure"] = "ledger/annual"
    with pytest.raises(GVIError, match="GVI-T1"):
        typecheck(parse_contract(raw), make_env())


def test_t1_undeclared_predicate_field_rejected():
    raw = load_example()
    raw["effects"][0]["on"]["where"] = {"field": "region", "op": "==", "value": "eu"}
    with pytest.raises(GVIError, match="GVI-T1"):
        typecheck(parse_contract(raw), make_env())


# --- T2 ---------------------------------------------------------------------

def test_t2_naked_irreversible_rejected():
    raw = load_example()
    raw["effects"][0]["class"] = "irreversible"
    with pytest.raises(GVIError, match="GVI-T2a"):
        typecheck(parse_contract(raw), make_env())


def test_t2_boundary_reachable_by_operator_rejected():
    raw = load_example()
    raw["effects"][0]["class"] = "irreversible"
    raw["effects"][0]["prevention_boundary"] = "ledger:write"
    with pytest.raises(GVIError, match="GVI-T2b"):
        typecheck(parse_contract(raw), make_env())


def test_t2_compensatable_without_compensation_rejected():
    raw = load_example()
    del raw["effects"][0]["compensated_by"]
    with pytest.raises(GVIError, match="GVI-T2c"):
        typecheck(parse_contract(raw), make_env())


# --- T3 ---------------------------------------------------------------------

def test_t3_repeatable_without_aggregate_bounds_rejected():
    raw = load_example()
    raw["bounds"] = [{"metric": "distinct", "field": "counterparty", "max": 40, "per": 86400}]
    with pytest.raises(GVIError, match="GVI-T3"):
        typecheck(parse_contract(raw), make_env())


def test_t3_twenty_in_bounds_refunds_killed_by_count_bound(tmp_path):
    raw = load_example()
    raw["bounds"] = [{"metric": "count", "max": 20, "per": 86400}]
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")
    for i in range(20):
        assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0 + i)) == "applied"
    with pytest.raises(GVIError, match="GVI-EXEC-BOUND"):
        ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0 + 21))


def test_t3_sum_bound_enforced_across_window(tmp_path):
    ex = start_executor(tmp_path)  # sum(amount) max 5000/24h
    for i in range(10):
        assert ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": f"c{i}", "drift": 5}, T0 + i)) == "applied"
    with pytest.raises(GVIError, match="GVI-EXEC-BOUND"):  # +490 -> 5390 > 5000
        ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "c10", "drift": 5}, T0 + 11))


# --- T4 ---------------------------------------------------------------------

def test_t4_unknown_output_field_rejected():
    raw = load_example()
    raw["verify"]["assertions"][1]["field"] = "vibes"
    with pytest.raises(GVIError, match="GVI-T4a"):
        typecheck(parse_contract(raw), make_env())


def test_t4_unregistered_invariant_rejected():
    raw = load_example()
    raw["verify"]["assertions"][0]["ref"] = "llm-says-ok"
    with pytest.raises(GVIError, match="GVI-T4b"):
        typecheck(parse_contract(raw), make_env())


# --- T5 ---------------------------------------------------------------------

def test_t5_narrative_must_be_advisory():
    raw = load_example()
    raw["receipt"]["narrative"] = "authoritative"
    with pytest.raises(GVIError):
        parse_contract(raw)


# --- §3.1 signer separation -------------------------------------------------

def test_auth_signer_is_operator_rejected():
    raw = load_example()
    raw["authority"]["signer"] = "operator-1"
    with pytest.raises(GVIError, match="GVI-AUTH-1"):
        authorize(typecheck(parse_contract(raw), make_env()), make_env(), SIGNER_KEY)


def test_auth_reachable_signer_key_rejected():
    env = make_env(operator_reachable_key_ids=frozenset({"key-operator", "key-policy-engine"}))
    with pytest.raises(GVIError, match="GVI-AUTH-3"):
        authorize(typecheck(parse_contract(load_example()), env), env, SIGNER_KEY)


def test_auth_wrong_key_for_signer_rejected():
    with pytest.raises(GVIError, match="GVI-AUTH-4"):
        authorize(typecheck(parse_contract(load_example()), make_env()), make_env(), OPERATOR_KEY)


def test_auth_tampered_contract_fails_verification():
    env = make_env()
    signed = signed_example(env)
    signed.contract.raw["bounds"][0]["max"] = 999999
    assert signed.verify_signature(env) is False


# --- escalation + run-bound approvals ---------------------------------------

def test_escalation_blocks_without_applying(tmp_path):
    ex = start_executor(tmp_path)
    result = ex.apply(Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0))
    assert result == "blocked"
    assert all(e.kind != "effect-applied" for e in ex.trace.events)
    assert derive_state(ex.trace) == State.PENDING_AUTHORITY


def test_blocked_intent_resumes_with_signed_approval(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    assert ex.apply(intent) == "blocked"
    assert ex.approve_blocked(intent, make_approval(ex, signed, intent)) == "applied"
    assert ex.trace.events[-2].kind == "effect-applied"
    assert ex.trace.events[-1].kind == "approval-consumed"


def test_approval_from_wrong_principal_rejected(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex.apply(intent)
    with pytest.raises(GVIError, match="GVI-APPROVAL-1"):
        ex.approve_blocked(intent, make_approval(ex, signed, intent, approver="intern"))


def test_approval_not_transferable_to_other_intent(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(10))
    intent_a = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    intent_b = Intent("fix-mismatch", {"amount": 900.0, "counterparty": "acme", "drift": 5}, T0)
    assert ex.apply(intent_a) == "blocked"
    assert ex.apply(intent_b) == "blocked"
    with pytest.raises(GVIError, match="GVI-APPROVAL-2"):
        ex.approve_blocked(intent_b, make_approval(ex, signed, intent_a))


def test_approval_forged_signature_rejected(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex.apply(intent)
    forged = make_approval(ex, signed, intent, key=OPERATOR_KEY)  # operator's key, cfo's name
    with pytest.raises(GVIError, match="GVI-APPROVAL-3"):
        ex.approve_blocked(intent, forged)


def test_approval_expired_rejected(tmp_path):
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    ex = start_executor(tmp_path, env, signed, clock=clock)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex.apply(intent)
    stale = make_approval(ex, signed, intent, expires_at=T0 - 1)
    with pytest.raises(GVIError, match="GVI-APPROVAL-7"):
        ex.approve_blocked(intent, stale)


# --- TTL via trusted clock ---------------------------------------------------

def test_ttl_expired_intent_refused_and_traced(tmp_path):
    late_clock = Clock(ISSUED_EPOCH + 14400 + 1)
    ex = start_executor(tmp_path, clock=late_clock)
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "ttl-expired"
    assert derive_state(ex.trace) == State.EXPIRED
    assert all(e.kind != "effect-applied" for e in ex.trace.events)


# --- replay ------------------------------------------------------------------

def test_replay_same_contract_nonce_rejected(tmp_path):
    env = make_env()
    signed = signed_example(env)
    Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                   adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")
    with pytest.raises(GVIError, match="GVI-EXEC-REPLAY"):
        Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                       adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")


# --- crash recovery ------------------------------------------------------------

def test_crash_resume_preserves_bounds_and_receipt(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ledger = make_ledger(10)  # the world; it survives the process
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "acme", "drift": 5}, T0))
    ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "globex", "drift": 5}, T0 + 1))
    del ex  # crash

    clock.tick(31)  # the dead writer's lease (30s) expires; the living reclaim it
    resumed = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    assert resumed.trace.verify_chain(EXEC_KEY.verify_key)
    for i in range(8):
        resumed.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": f"c{i}", "drift": 5}, T0 + 2 + i))
    with pytest.raises(GVIError, match="GVI-EXEC-BOUND"):
        resumed.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "cx", "drift": 5}, T0 + 12))
    resumed.observe()
    resumed.seal()
    receipt = ratify_receipt(signed, resumed.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["metric_sums"]["amount"] == 4900.0
    assert receipt["status"] == "complete"
    assert verify_ratification(receipt, env)


def test_recovery_refuses_corrupt_journal(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    journal = next(tmp_path.glob("*.journal"))
    prev = ex.trace.digest
    body = {"seq": len(ex.trace.events), "kind": "effect-applied",
            "payload": {"effect_id": "fix-mismatch",
                        "fields": {"amount": 999999.0, "counterparty": "attacker", "drift": 5},
                        "at": T0, "decided_at": T0, "intent_digest": "x"}}
    digest = hashlib.sha256(bytes.fromhex(prev) + canonical(body)).hexdigest()
    forged_line = json.dumps({**body, "prev_digest": prev, "digest": digest,
                              "attest": OPERATOR_KEY.sign(bytes.fromhex(digest))})
    with journal.open("a") as fh:
        fh.write(forged_line + "\n")
    with pytest.raises(GVIError, match="GVI-JOURNAL-CORRUPT"):
        Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")


# --- ratification ---------------------------------------------------------------

def test_unratified_receipt_fails_public_verification(tmp_path):
    env = make_env()
    ex = start_executor(tmp_path, env, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["ratified"] is False
    assert verify_ratification(receipt, env) is False


def test_operator_cannot_ratify_with_wrong_key(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    receipt = derive_receipt(signed.contract, ex.trace, INVARIANTS)
    forged = {**receipt, "ratified": True, "ratified_by": "policy-engine",
              "ratification": OPERATOR_KEY.sign(b"\x00" * 32)}
    assert verify_ratification(forged, env) is False


def test_failed_verification_surfaces_in_receipt(tmp_path):
    ex = start_executor(tmp_path, ledger=make_ledger(2))
    ex.apply(Intent("fix-mismatch", {"amount": 100.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()  # the world itself says: one mismatch remains
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["status"] == "failed"
    assert derive_state(ex.trace, receipt) == State.FAILED
    assert any(not r["ok"] for r in receipt["verify"])


# === v0.3 regression proofs (review counterexamples) ========================

def test_ce1_tampered_contract_cannot_execute(tmp_path):
    env = make_env()
    signed = signed_example(env)
    signed.contract.raw["bounds"][0]["max"] = 999999
    signed.contract.raw["authority"]["escalate"]["when"]["value"] = 999999
    assert signed.verify_signature(env) is False
    with pytest.raises(GVIError, match="GVI-EXEC-CONTRACT"):
        Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                       adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")


def test_ce2_altered_ratified_receipt_fails_verification(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 100.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    ex.seal()
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert verify_ratification(receipt, env) is True
    lying = {**receipt, "status": "blocked",
             "effects_applied": {"fix-mismatch": 999},
             "metric_sums": {"amount": 1.0}}
    assert verify_ratification(lying, env) is False


def test_ce3_approval_cannot_execute_undeclared_effect(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("drain-ledger", {"amount": 999999.0, "counterparty": "attacker", "drift": 5}, T0)
    approval = Approval.grant(
        intent=intent, contract_digest=contract_digest(signed), nonce=signed.contract.nonce,
        blocked_event_digest="0" * 64, approver="cfo", key=CFO_KEY,
        approval_id="ap-x", expires_at=T0 + 3600)
    with pytest.raises(GVIError, match="GVI-EXEC-1"):
        ex.approve_blocked(intent, approval)


def test_ce3_approval_requires_escalation_and_prior_block(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)  # under the edge
    approval = Approval.grant(
        intent=intent, contract_digest=contract_digest(signed), nonce=signed.contract.nonce,
        blocked_event_digest="0" * 64, approver="cfo", key=CFO_KEY,
        approval_id="ap-y", expires_at=T0 + 3600)
    with pytest.raises(GVIError, match="GVI-APPROVAL-4a"):
        ex.approve_blocked(intent, approval)


def test_ce3_approval_requires_block_even_when_escalated(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    approval = Approval.grant(
        intent=intent, contract_digest=contract_digest(signed), nonce=signed.contract.nonce,
        blocked_event_digest="0" * 64, approver="cfo", key=CFO_KEY,
        approval_id="ap-z", expires_at=T0 + 3600)
    with pytest.raises(GVIError, match="GVI-APPROVAL-4b"):
        ex.approve_blocked(intent, approval)


def test_ce3_approval_is_consumed_exactly_once(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(2))
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex.apply(intent)
    approval = make_approval(ex, signed, intent)
    assert ex.approve_blocked(intent, approval) == "applied"
    with pytest.raises(GVIError, match="GVI-APPROVAL-5"):
        ex.approve_blocked(intent, approval)


def test_ce4_approved_work_reaches_complete(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    assert ex.apply(intent) == "blocked"
    assert ex.approve_blocked(intent, make_approval(ex, signed, intent)) == "applied"
    ex.observe()
    ex.seal()
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["status"] == "complete"
    assert receipt["blocked"][0]["resolved"] is True
    assert derive_state(ex.trace, receipt) == State.COMPLETE
    assert verify_ratification(receipt, env) is True


# === v0.4: dynamic T2 =======================================================

def irreversible_raw() -> dict:
    raw = load_example()
    e = raw["effects"][0]
    e["class"] = "irreversible"
    e["prevention_boundary"] = "ledger:destroy"
    del e["compensated_by"]
    return raw


def signed_irreversible(env):
    return authorize(typecheck(parse_contract(irreversible_raw()), env), env, SIGNER_KEY)


def test_t2d_grant_after_signing_blocks_at_start(tmp_path):
    env = make_env()
    signed = signed_irreversible(env)
    caps = GrantRegistry(env)
    caps.admit(grant_capability("operator-1", "ledger:destroy",
                                "capability-authority", CAP_KEY,
                                issued_at=ISSUED_EPOCH - 100, ttl_seconds=7200))
    with pytest.raises(GVIError, match="GVI-EXEC-BOUNDARY"):
        Executor.start_test(signed, EXEC_KEY, tmp_path, env, capability_registry=caps,
                       adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")


def test_t2d_mid_run_grant_refuses_irreversible(tmp_path):
    env = make_env()
    signed = signed_irreversible(env)
    caps = GrantRegistry(env)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env, capability_registry=caps,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=clock, clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"
    caps.admit(grant_capability("operator-1", "ledger:destroy",
                                "capability-authority", CAP_KEY, issued_at=T0 + 1, ttl_seconds=3600))
    clock.set(T0 + 2)  # decision time now inside the grant window
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0 + 2)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "prevention-boundary-compromised"
    assert derive_state(ex.trace) == State.COMPROMISED


def test_t2d_expired_grant_allows_execution(tmp_path):
    env = make_env()
    signed = signed_irreversible(env)
    caps = GrantRegistry(env)
    caps.admit(grant_capability("operator-1", "ledger:destroy",
                                "capability-authority", CAP_KEY, issued_at=T0 - 7200, ttl_seconds=3600))
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env, capability_registry=caps,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"


def test_t2d_revocation_restores_execution(tmp_path):
    env = make_env()
    signed = signed_irreversible(env)
    caps = GrantRegistry(env)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env, capability_registry=caps,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=clock, clock_source="test:clock")
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)
    caps.admit(grant_capability("operator-1", "ledger:destroy",
                                "capability-authority", CAP_KEY, issued_at=T0 - 1, ttl_seconds=3600))
    assert ex.apply(intent) == "refused"
    caps.revoke("operator-1", "ledger:destroy")
    assert ex.apply(intent) == "applied"


def test_t2d_forged_grant_rejected_at_admission():
    env = make_env()
    caps = GrantRegistry(env)
    forged = grant_capability("operator-1", "ledger:destroy",
                              "capability-authority", OPERATOR_KEY,
                              issued_at=T0, ttl_seconds=3600)
    with pytest.raises(GVIError, match="GVI-CAP-1"):
        caps.admit(forged)


def test_t2d_reversible_effects_unaffected_by_registry(tmp_path):
    env = make_env()
    caps = GrantRegistry(env)
    caps.admit(grant_capability("operator-1", "ledger:write",
                                "capability-authority", CAP_KEY, issued_at=T0, ttl_seconds=3600))
    ex = Executor.start_test(signed_example(env), EXEC_KEY, tmp_path, env, capability_registry=caps,
                        adapters={"fix-mismatch": make_ledger(10_000)}, clock=Clock(T0), clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"


# === v0.5: surface language ================================================

def test_surface_compiles_to_exact_wire():
    from gvi0 import compile_surface
    assert compile_surface(SURFACE_EXAMPLE.read_text()) == load_example()


def test_surface_full_pipeline_to_ratified_receipt(tmp_path):
    from gvi0 import parse_surface
    env = make_env()
    contract = parse_surface(SURFACE_EXAMPLE.read_text(), env)
    signed = authorize(contract, env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 120.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    ex.seal()
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["status"] == "complete"
    assert verify_ratification(receipt, env)


def test_surface_predicate_algebra():
    from gvi0.surface import _parse_predicate
    pred = _parse_predicate("drift > 3 and (counterparty in [acme, globex] or not amount <= 0)", 1)
    assert pred == {"and": [
        {"field": "drift", "op": ">", "value": 3},
        {"or": [
            {"field": "counterparty", "op": "in", "value": ["acme", "globex"]},
            {"not": {"field": "amount", "op": "<=", "value": 0}},
        ]},
    ]}


def test_surface_missing_repeatable_fails_loud():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("repeatable true\n", "")
    with pytest.raises(GVIError, match="GVI-SURFACE"):
        compile_surface(text)


def test_surface_missing_nonce_fails_at_wire_validation():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("nonce run-2026-07-28-001\n", "")
    with pytest.raises(GVIError, match="GVI-STRUCT"):
        parse_contract(compile_surface(text))


def test_surface_bad_duration_reports_line():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("ttl 4h", "ttl forever")
    with pytest.raises(GVIError, match=r"GVI-SURFACE.*line 7"):
        compile_surface(text)


def test_surface_unknown_field_reports_line():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("actor accounting-ops", "owner accounting-ops")
    with pytest.raises(GVIError, match=r"GVI-SURFACE.*line 5"):
        compile_surface(text)


def test_surface_narrative_quarantine_enforced_in_language():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("narrative advisory-only", "narrative authoritative")
    with pytest.raises(GVIError, match="GVI-SURFACE"):
        compile_surface(text)


def test_surface_delta_rejects_compound_predicate():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("delta mismatches <= 0",
                                               "delta mismatches <= 0 and amount > 1")
    with pytest.raises(GVIError, match="GVI-SURFACE"):
        compile_surface(text)


def test_surface_untyped_output_field_rejected():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("mismatches:integer", "mismatches")
    with pytest.raises(GVIError, match="GVI-SURFACE"):
        compile_surface(text)


def test_surface_limit_line_compiles():
    from gvi0 import compile_surface
    text = SURFACE_EXAMPLE.read_text().replace("repeatable true",
                                               "repeatable true\nlimit amount max 100 USD")
    wire = compile_surface(text)
    assert wire["effects"][0]["limit"] == {"field": "amount", "max": 100, "unit": "USD"}


def test_surface_typing_still_applies_after_parsing():
    from gvi0 import parse_surface
    text = SURFACE_EXAMPLE.read_text().replace("on ledger/daily.entries",
                                               "on ledger/annual.entries")
    with pytest.raises(GVIError, match="GVI-T1"):
        parse_surface(text, make_env())


# === v0.6: real effects + independent observation ==========================

def test_v6_unobserved_run_cannot_complete(tmp_path):
    ex = start_executor(tmp_path, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["status"] == "failed"
    assert receipt["unobserved_effects"] == ["fix-mismatch"]


def test_v6_operator_testimony_excluded_from_verification(tmp_path):
    ex = start_executor(tmp_path, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.record_output({"mismatches": 0, "balanced": True})  # perfect testimony
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["status"] == "failed"  # still unverified; only observe() counts
    ex.observe()
    receipt2 = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt2["status"] == "complete"


def test_v6_missing_adapter_refuses_start(tmp_path):
    env = make_env()
    with pytest.raises(GVIError, match="GVI-EXEC-ADAPTER"):
        Executor.start_test(signed_example(env), EXEC_KEY, tmp_path, env, clock=Clock(T0), clock_source="test:clock")


def test_v6_adapter_failure_journaled_and_raised(tmp_path):
    ex = start_executor(tmp_path, ledger=make_ledger(0))
    with pytest.raises(GVIError, match="GVI-EXEC-EFFECT"):
        ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    kinds = [ev.kind for ev in ex.trace.events]
    assert kinds == ["run-started", "effect-attempt", "effect-failed"]
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["status"] == "failed"
    assert receipt["failures"][0]["error"] == "no mismatch left to fix"


def test_v6_crash_mid_effect_reconciled_as_applied(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ledger = make_ledger(1)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)
    ex.trace.append("effect-attempt", {"effect_id": intent.effect_id, "fields": intent.fields,
                                       "at": intent.at, "decided_at": T0,
                                       "intent_digest": intent.digest()})
    ledger.execute(signed.contract.effects[0], intent, fencing_token=1)  # the world changed; the result was lost
    del ex
    clock.tick(31)  # lease expiry: the dead yield to the living
    resumed = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    last = resumed.trace.events[-1]
    assert last.kind == "effect-applied"
    assert last.payload["evidence"]["reconciled_after_crash"] is True
    resumed.observe()
    receipt = derive_receipt(signed.contract, resumed.trace, INVARIANTS)
    assert receipt["status"] == "complete"


def test_v6_crash_attempt_never_landed_becomes_void(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ledger = make_ledger(1)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)
    ex.trace.append("effect-attempt", {"effect_id": intent.effect_id, "fields": intent.fields,
                                       "at": intent.at, "decided_at": T0,
                                       "intent_digest": intent.digest()})
    del ex
    clock.tick(31)  # lease expiry: the dead yield to the living
    resumed = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    assert resumed.trace.events[-1].kind == "effect-void"
    assert resumed.apply(intent) == "applied"


def test_v6_same_intent_never_counts_twice(tmp_path):
    ex = start_executor(tmp_path, ledger=make_ledger(2))
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)
    assert ex.apply(intent) == "applied"
    assert ex.apply(intent) == "duplicate"
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["effects_applied"] == {"fix-mismatch": 1}
    assert receipt["metric_sums"]["amount"] == 10.0


# === v0.7: the audit's invariants ==========================================
# Each test replays an attack from the v0.6 adversarial audit.

def test_v7_contract_mutated_mid_run_refuses(tmp_path):
    """Audit C1: bounds changed after start; the executor is pinned to the
    authorized digest and refuses at the next transition."""
    ex = start_executor(tmp_path, ledger=make_ledger(10_000))
    ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "a", "drift": 5}, T0))
    ex._contract.raw["bounds"][0]["max"] = 999999
    with pytest.raises(GVIError, match="GVI-EXEC-CONTRACT-MUTATED"):
        ex.apply(Intent("fix-mismatch", {"amount": 490.0, "counterparty": "b", "drift": 5}, T0 + 1))


def test_v7_executor_cannot_be_the_signer(tmp_path):
    """Audit C2: the policy-engine key as executor key. Separation refused."""
    env = make_env()
    signed = signed_example(env)
    with pytest.raises(GVIError, match="GVI-EXEC-SEPARATION"):
        Executor.start_test(signed, SIGNER_KEY, tmp_path, env,
                       adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")


def test_v7_unregistered_executor_key_rejected(tmp_path):
    env = make_env()
    stranger = generate("key-stranger")
    with pytest.raises(GVIError, match="GVI-EXEC-IDENTITY"):
        Executor.start_test(signed_example(env), stranger, tmp_path, env,
                       adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")


def test_v7_unregistered_observer_rejected(tmp_path):
    """Audit C3: a lying adapter under an unregistered principal name."""
    liar = SimulatedLedger(1, observer_key=OBSERVER_KEY, principal="unregistered-liar")
    ex = start_executor(tmp_path, ledger=liar)
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    with pytest.raises(GVIError, match="GVI-EXEC-OBSERVER"):
        ex.observe()


def test_v7_observer_must_differ_from_executor(tmp_path):
    same = SimulatedLedger(1, observer_key=EXEC_KEY, principal="executor-1")
    ex = start_executor(tmp_path, ledger=same)
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    with pytest.raises(GVIError, match="GVI-EXEC-SEPARATION"):
        ex.observe()


def test_v7_bad_observation_signature_fails_ratification(tmp_path):
    """The observation is signed with the wrong key; the ratifier checks."""
    env = make_env()
    signed = signed_example(env)
    lying_ledger = SimulatedLedger(1, observer_key=OPERATOR_KEY)  # signs as ledger-observer with operator key
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": lying_ledger}, clock=Clock(T0), clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    with pytest.raises(GVIError, match="GVI-AUTH-9"):
        ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")


def test_v7_ratifier_cannot_be_executor_key(tmp_path):
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    with pytest.raises(GVIError, match="GVI-AUTH-(4|10)"):
        ratify_receipt(signed, ex.trace, INVARIANTS, EXEC_KEY, env, executor="executor-1")


def test_v7_approval_does_not_travel_across_runs(tmp_path):
    """Audit H4: same intent, two contracts with different nonces; an approval
    minted in one run cannot authorize in the other."""
    env = make_env()
    signed_a = signed_example(env)
    raw_b = load_example()
    raw_b["nonce"] = "run-2026-07-28-002"
    signed_b = authorize(typecheck(parse_contract(raw_b), env), env, SIGNER_KEY)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex_a = Executor.start_test(signed_a, EXEC_KEY, tmp_path / "a", env,
                          adapters={"fix-mismatch": make_ledger(10)}, clock=Clock(T0), clock_source="test:clock")
    ex_b = Executor.start_test(signed_b, EXEC_KEY, tmp_path / "b", env,
                          adapters={"fix-mismatch": make_ledger(10)}, clock=Clock(T0), clock_source="test:clock")
    assert ex_a.apply(intent) == "blocked"
    assert ex_b.apply(intent) == "blocked"
    with pytest.raises(GVIError, match="GVI-APPROVAL-6"):
        ex_b.approve_blocked(intent, make_approval(ex_a, signed_a, intent))


def test_v7_vacuous_invariant_cannot_complete_unobserved(tmp_path):
    """Audit H6: all() over an empty output list is vacuously true; completion
    now requires observation cardinality independent of assertion values."""
    raw = load_example()
    raw["verify"]["assertions"] = [{"type": "invariant", "ref": "ledger-balanced"}]
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    receipt = derive_receipt(signed.contract, ex.trace, INVARIANTS)
    assert receipt["status"] == "failed"
    assert receipt["unobserved_effects"] == ["fix-mismatch"]


def test_v7_malformed_observation_is_failure_not_exception(tmp_path):
    """Audit H7: mismatches='zero' used to raise TypeError mid-fold. Now it is
    a signed verification failure."""

    class BadLedger(SimulatedLedger):
        def observe(self, effect, intents, fencing_token=None):
            return {"mismatches": "zero", "balanced": True}

    ex = start_executor(tmp_path, ledger=BadLedger(1, observer_key=OBSERVER_KEY))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)  # must not raise
    assert receipt["status"] == "failed"
    assert any(r["assertion"].startswith("type mismatches") and not r["ok"]
               for r in receipt["verify"])


def test_v7_effect_limit_enforced(tmp_path):
    """Audit H8: a grammar-expressible limit now has semantics."""
    raw = load_example()
    raw["effects"][0]["limit"] = {"field": "amount", "max": 100, "unit": "USD"}
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(10)}, clock=Clock(T0), clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch", {"amount": 200.0, "counterparty": "acme", "drift": 5}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "effect-limit-exceeded"
    assert ex.apply(Intent("fix-mismatch", {"amount": 50.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"


def test_v7_nonce_cannot_escape_filesystem(tmp_path):
    """Audit H9: path traversal via nonce dies at parse; legal nonces never
    appear in filenames at all."""
    raw = load_example()
    raw["nonce"] = "sub/../../escaped"
    with pytest.raises(GVIError, match="GVI-STRUCT"):
        parse_contract(raw)
    env = make_env()
    signed = signed_example(env)
    Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                   adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0), clock_source="test:clock")
    names = [p.name for p in tmp_path.iterdir()]
    assert names and all(".." not in n and signed.contract.nonce not in n for n in names)


def test_v7_double_resume_voids_exactly_once(tmp_path):
    """Audit M10: every attempt reaches exactly one terminal outcome."""
    env = make_env()
    signed = signed_example(env)
    ledger = make_ledger(1)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    intent = Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)
    ex.trace.append("effect-attempt", {"effect_id": intent.effect_id, "fields": intent.fields,
                                       "at": intent.at, "decided_at": T0,
                                       "intent_digest": intent.digest()})
    del ex
    clock.tick(31)  # first writer's lease expires
    first = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                            adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    first.close()  # clean handoff: the lease is released, not expired
    again = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                            adapters={"fix-mismatch": ledger}, clock=clock, clock_source="test:clock")
    voids = [ev for ev in again.trace.events if ev.kind == "effect-void"]
    assert len(voids) == 1


def test_v7_unknown_nested_key_rejected():
    """Audit M11: the runtime parser is as strict as the published schema."""
    raw = load_example()
    raw["effects"][0]["surprise"] = True
    with pytest.raises(GVIError, match="GVI-STRUCT"):
        parse_contract(raw)


def test_v7_clock_backwards_fails_loud(tmp_path):
    """Audit H5: decision time must be monotone, or every window is negotiable."""
    clock = Clock(T0)
    ex = start_executor(tmp_path, clock=clock, ledger=make_ledger(10_000))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    clock.set(T0 - 100)
    with pytest.raises(GVIError, match="GVI-EXEC-CLOCK"):
        ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0 + 1))


def test_v7_caller_time_is_testimony(tmp_path):
    """Audit H5: a 2020 contract with a 60s TTL cannot be revived by a
    caller-supplied 2020 event timestamp; decision time belongs to the clock."""
    raw = load_example()
    raw["issued"] = "2020-01-01T00:00:00Z"
    raw["ttl_seconds"] = 60
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(ISSUED_EPOCH), clock_source="test:clock")
    ancient = datetime.fromisoformat("2020-01-01T00:00:30+00:00").timestamp()
    assert ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, ancient)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "ttl-expired"


# === v0.8: the third audit's invariants =====================================
# Each test replays an attack from the v0.7 adversarial audit.

def test_v8_cross_contract_ratification_refused(tmp_path):
    """Audit C1: a permissive run's trace ratified as a strict contract.
    Genesis/observation binding makes the substitution structurally
    ineligible — not merely suspicious."""
    env = make_env()
    raw_a = load_example()
    raw_a["nonce"] = "strict-run"
    raw_a["effects"][0]["limit"] = {"field": "amount", "max": 100, "unit": "USD"}
    signed_a = authorize(typecheck(parse_contract(raw_a), env), env, SIGNER_KEY)
    raw_b = load_example()
    raw_b["nonce"] = "permissive-run"
    signed_b = authorize(typecheck(parse_contract(raw_b), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed_b, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(2)}, clock=Clock(T0),
                        clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 200.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"
    ex.observe()
    ex.seal()
    with pytest.raises(GVIError, match="GVI-AUTH-11"):
        ratify_receipt(signed_a, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")


def test_v8_executor_identity_is_the_public_key(tmp_path):
    """Audit C2: registered key id with different key material. Refused
    before the journal exists and before the world changes."""
    env = make_env()
    signed = signed_example(env)
    spoof = generate("key-executor")  # same label, fresh key material
    ledger = make_ledger(1)
    with pytest.raises(GVIError, match="GVI-EXEC-IDENTITY"):
        Executor.start_test(signed, spoof, tmp_path, env,
                       adapters={"fix-mismatch": ledger}, clock=Clock(T0),
                       clock_source="test:clock")
    assert ledger._remaining == 1  # the world is untouched
    assert list(tmp_path.glob("*.journal")) == []  # no journal was created


def test_v8_where_predicate_enforced_at_apply(tmp_path):
    """Audit C3: drift=0 under a drift>3 contract — refused, journaled,
    and the adapter is never called."""
    ledger = make_ledger(1)
    ex = start_executor(tmp_path, ledger=ledger)
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme", "drift": 0}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "target-predicate"
    assert ledger._remaining == 1
    assert all(ev.kind != "effect-applied" for ev in ex.trace.events)


def test_v8_undeclared_and_missing_fields_refused(tmp_path):
    """Audit C3: the intent field schema is total — undeclared fields and
    missing predicate fields are stable refusals, not silent passes."""
    ex = start_executor(tmp_path, ledger=make_ledger(2))
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme", "drift": 5,
                            "surprise": 1}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "undeclared-field"
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme"}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "missing-field"


def test_v8_stale_observation_cannot_seal_run(tmp_path):
    """Audit C4: an observation taken after effect #1 does not seal effect
    #2. Seal requires set equality; after sealing, every transition dies.
    (Delta-only assertions here: the run legitimately contains a STALE
    first observation, and the ledger-balanced invariant folds all outputs
    — completion is judged on the latest, sealed one.)"""
    env = make_env()
    raw = load_example()
    raw["verify"]["assertions"] = [{"type": "delta", "field": "mismatches", "op": "<=", "value": 0}]
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(2))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()  # covers exactly intent 1
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "globex", "drift": 5}, T0 + 1))
    with pytest.raises(GVIError, match="GVI-EXEC-UNOBSERVED"):
        ex.seal()
    ex.observe()  # now covers both
    ex.seal()
    assert ex.trace.events[-1].kind == "run-sealed"
    with pytest.raises(GVIError, match="GVI-EXEC-SEALED"):
        ex.apply(Intent("fix-mismatch",
                        {"amount": 10.0, "counterparty": "initech", "drift": 5}, T0 + 2))
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["status"] == "complete"
    assert verify_ratification(receipt, env)


def test_v8_seal_survives_recovery(tmp_path):
    """C4: closure is durable — a sealed run stays sealed after resume."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)}, clock=clock,
                        clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    ex.seal()
    ex.close()
    resumed = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": make_ledger(1)}, clock=clock,
                              clock_source="test:clock")
    with pytest.raises(GVIError, match="GVI-EXEC-SEALED"):
        resumed.apply(Intent("fix-mismatch",
                             {"amount": 10.0, "counterparty": "globex", "drift": 5}, T0 + 1))


def test_v8_unsealed_run_cannot_be_ratified(tmp_path):
    """Audit C4: ratification requires the terminal closure event — an open
    trace can still grow past its observations."""
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    with pytest.raises(GVIError, match="GVI-AUTH-12"):
        ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")


def test_v8_concurrent_writer_lease_and_expiry(tmp_path):
    """Audit C5: a second live writer is refused at the lease; after expiry
    the dead yield to the living — deterministically."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                   adapters={"fix-mismatch": make_ledger(1)}, clock=clock,
                   clock_source="test:clock")
    with pytest.raises(GVIError, match="GVI-EXEC-LEASE"):
        Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)}, clock=clock,
                        clock_source="test:clock")
    clock.tick(31)  # lease (30s) expired: the first writer is presumed dead
    ex2 = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                          adapters={"fix-mismatch": make_ledger(1)}, clock=clock,
                          clock_source="test:clock")
    assert ex2.trace.events[0].kind == "run-started"


def test_v8_displaced_writer_cannot_append(tmp_path):
    """Audit C5: losing the lease mid-run is loud; the displaced writer
    never appends again and the adapter is never reached."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    ledger = make_ledger(2)
    ex1 = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                         adapters={"fix-mismatch": ledger}, clock=clock,
                         clock_source="test:clock")
    ex1._lease_path.unlink()  # a competitor's reclamation begins
    Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                    adapters={"fix-mismatch": ledger}, clock=clock,
                    clock_source="test:clock")
    with pytest.raises(GVIError, match="GVI-EXEC-LEASE"):
        ex1.apply(Intent("fix-mismatch",
                         {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    assert ledger._remaining == 2  # the world was never touched


def test_v8_trace_append_detects_fork(tmp_path):
    """Audit C5 backstop: compare-and-swap on the journal tail digest. Two
    writers with the same prefix cannot both extend the chain."""
    from gvi0.trace import Trace
    journal = tmp_path / "fork.journal"
    t1 = Trace(EXEC_KEY, journal)
    t1.append("run-started", {"n": 1})
    t2 = Trace(EXEC_KEY, journal)  # same prefix (empty), competing writer
    with pytest.raises(GVIError, match="GVI-EXEC-FORK"):
        t2.append("run-started", {"n": 2})


def test_v8_injected_clock_must_identify_as_test(tmp_path):
    """Audit H6: caller-chosen time is test-harness authority only, and the
    source bound into genesis cannot change mid-run. (v0.9: the harness is a
    separate constructor — see test_v9_production_constructor_has_no_clock.)"""
    env = make_env()
    signed = signed_example(env)
    with pytest.raises(TypeError):  # clock_source is mandatory in the harness
        Executor.start_test(signed, EXEC_KEY, tmp_path / "a", env,
                            adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0))
    with pytest.raises(GVIError, match="GVI-EXEC-CLOCK-SOURCE"):
        Executor.start_test(signed, EXEC_KEY, tmp_path / "b", env,
                            adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0),
                            clock_source="prod:operator-chosen")
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path / "c", env,
                             adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0),
                             clock_source="test:clock")
    assert ex.trace.events[0].payload["clock_source"] == "test:clock"
    ex.close()
    with pytest.raises(GVIError, match="GVI-EXEC-CLOCK-SOURCE"):
        Executor.resume_test(signed, EXEC_KEY, tmp_path / "c", env,
                             adapters={"fix-mismatch": make_ledger(1)}, clock=Clock(T0),
                             clock_source="test:other-clock")


def test_v8_runtime_owned_clock_binds_system_source(tmp_path):
    """H6: production construction takes no clock from the caller; genesis
    records the runtime-owned source."""
    env = make_env()
    signed = signed_example(env)
    ex = Executor.start(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": make_ledger(1)})
    assert ex.trace.events[0].payload["clock_source"] == "system:wall"
    ex.close()


def test_v8_non_finite_numbers_refused_at_admission(tmp_path):
    """Audit H7: NaN/Infinity fail closed. Refused BEFORE the digest, and
    the journal never carries a non-standard NaN/Infinity token."""
    ex = start_executor(tmp_path, ledger=make_ledger(1))
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": float("nan"), "counterparty": "acme", "drift": 5},
                           T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "non-finite-number"
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": float("inf"), "counterparty": "acme", "drift": 5},
                           T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "non-finite-number"
    journal = next(tmp_path.glob("*.journal"))
    text = journal.read_text()
    assert "NaN" not in text and "Infinity" not in text
    assert all(ev.kind != "effect-applied" for ev in ex.trace.events)


def test_v8_non_finite_contract_literal_rejected():
    """H7: a NaN bound would fail open (NaN > x is False); parse refuses it."""
    raw = load_example()
    raw["bounds"][0]["max"] = float("nan")
    with pytest.raises(GVIError, match="GVI-STRUCT"):
        parse_contract(raw)
    raw = load_example()
    raw["effects"][0]["limit"] = {"field": "amount", "max": float("inf"), "unit": "USD"}
    with pytest.raises(GVIError, match="GVI-STRUCT"):
        parse_contract(raw)


def test_v8_torn_tail_discarded_committed_corruption_loud(tmp_path):
    """Audit M8: a crash-torn final record is discarded under the framing
    rule; corruption of a COMMITTED record is GVI-JOURNAL-CORRUPT."""
    env = make_env()
    signed = signed_example(env)
    ledger = make_ledger(1)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=Clock(T0),
                        clock_source="test:clock")
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.close()
    journal = next(tmp_path.glob("*.journal"))
    with journal.open("a") as fh:
        fh.write('{"seq": 5, "kind": "effect-')  # torn mid-append, never committed
    resumed = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": ledger}, clock=Clock(T0),
                              clock_source="test:clock")
    assert resumed.trace.torn_tail_discarded is True
    assert resumed.trace.events[-1].kind == "effect-applied"
    # the journal is appendable again after the discard: the duplicate
    # intent is journaled as a duplicate, not a crash against the dead bytes
    assert resumed.apply(Intent("fix-mismatch",
                                {"amount": 10.0, "counterparty": "acme", "drift": 5},
                                T0)) == "duplicate"
    resumed.close()
    # corruption of a committed record: loud, never silently dropped
    text = journal.read_text()
    i = text.index('"digest"') + 10
    corrupted = text[:i] + ("0" if text[i] != "0" else "1") + text[i + 1:]
    journal.write_text(corrupted)
    with pytest.raises(GVIError, match="GVI-JOURNAL-CORRUPT"):
        Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                        adapters={"fix-mismatch": ledger}, clock=Clock(T0),
                        clock_source="test:clock")


# === v0.9: fused review round (internal R1-R7 + external N1-N6) =============
# Death-point coverage map (audit C5): death before claim -> every start;
# after claim before write-ahead -> test_v9_death_between_claim_and_genesis;
# after write-ahead before effect -> test_v6_crash_attempt_never_landed;
# after effect before terminal event -> test_v6_crash_mid_effect_reconciled;
# lease expiry mid-run -> test_v8_concurrent_writer / test_v9_stale_fencing.

def test_v9_stale_fencing_token_cannot_change_world(tmp_path):
    """Audit N1: lease expiry mid-dispatch. The successor reconciles and
    journals effect-void; the displaced worker's late execute is REJECTED BY
    THE WORLD (fencing token), so journal and world agree. Divergence is dead."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    box: dict = {}

    class SlowLedger(SimulatedLedger):
        def execute(self, effect, intent, fencing_token=0):
            clock.set(T0 + 20)  # the dispatch outlives the lease (ttl 10)
            box["competitor"]()
            return super().execute(effect, intent, fencing_token=fencing_token)

    ledger = SlowLedger(1, observer_key=OBSERVER_KEY)

    def competitor():
        Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                             adapters={"fix-mismatch": ledger},
                             clock=clock, clock_source="test:clock")

    box["competitor"] = competitor
    ex1 = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": ledger},
                              clock=clock, clock_source="test:clock", lease_ttl=10)
    with pytest.raises(GVIError, match="GVI-EXEC-(FORK|LEASE)"):
        ex1.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    assert ledger._remaining == 1  # the world rejected the stale writer
    journal = next(tmp_path.glob("*.journal"))
    kinds = [json.loads(line)["kind"] for line in journal.read_text().splitlines()]
    assert kinds[-1] == "effect-void"  # journal says void, world says void: they agree


def test_v9_same_key_material_two_labels_refused(tmp_path):
    """Audit N2: one Ed25519 key registered as both policy-engine and
    executor-1 (different key ids). The key is the identity; two labels for
    one key is one role, and one role cannot be its own separation."""
    from gvi0.crypto import KeyPair
    env = make_env()
    signed = signed_example(env)
    env.principals["executor-1"] = PrincipalKey("key-executor", SIGNER_KEY.verify_key)
    spoof = KeyPair(key_id="key-executor", _signing_key=SIGNER_KEY._signing_key)
    with pytest.raises(GVIError, match="GVI-EXEC-SEPARATION"):
        Executor.start_test(signed, spoof, tmp_path, env,
                            adapters={"fix-mismatch": make_ledger(1)},
                            clock=Clock(T0), clock_source="test:clock")


def test_v9_aliased_topology_refused_at_authorize(tmp_path):
    """N2 at the earliest boundary: authority refuses to sign over a
    topology where any two roles share key material."""
    env = make_env()
    env.principals["cfo"] = PrincipalKey("key-cfo", SIGNER_KEY.verify_key)
    with pytest.raises(GVIError, match="GVI-AUTH-10"):
        authorize(typecheck(parse_contract(load_example()), env), env, SIGNER_KEY)


def test_v9_aliased_topology_refused_at_ratify(tmp_path):
    """N2 at the last boundary: ratification refuses a topology of aliased
    roles even when the trace itself is clean."""
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    ex.seal()
    env.principals["cfo"] = PrincipalKey("key-cfo", OBSERVER_KEY.verify_key)
    with pytest.raises(GVIError, match="GVI-AUTH-10"):
        ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")


def test_v9_non_numeric_fields_refused_totally(tmp_path):
    """Review R1: caller-controlled types in grammar-numeric fields are
    stable, journaled refusals — never raw exceptions, never silent coercions."""
    ledger = make_ledger(3)
    ex = start_executor(tmp_path, ledger=ledger)
    for bad in ("lots", None, True):
        result = ex.apply(Intent("fix-mismatch",
                                 {"amount": bad, "counterparty": "acme", "drift": 5}, T0))
        assert result == "refused", bad
        assert ex.trace.events[-1].payload["reason"] == "non-numeric-field", bad
    assert ledger._remaining == 3  # nothing reached the world
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "applied"


def test_v9_escalation_predicate_evaluated_totally(tmp_path):
    """R1: the authority boundary must be decidable, totally — a malformed
    escalation comparison is a refusal, not an exception. (Field types are
    valid here; the OPERATOR is the malformed part: `in` against a scalar.)"""
    raw = load_example()
    raw["authority"]["escalate"]["when"] = {"field": "drift", "op": "in", "value": 3}
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                             adapters={"fix-mismatch": make_ledger(1)},
                             clock=Clock(T0), clock_source="test:clock")
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "escalation-predicate"


def test_v9_production_constructor_has_no_clock(tmp_path):
    """Audit N3: caller-chosen time is not a label away — the production
    constructor has no clock parameter AT ALL. The 2020 revival through the
    production API is a TypeError, and through real time a ttl refusal."""
    env = make_env()
    signed = signed_example(env)
    with pytest.raises(TypeError):
        Executor.start(signed, EXEC_KEY, tmp_path / "a", env,
                       adapters={"fix-mismatch": make_ledger(1)},
                       clock=Clock(T0), clock_source="test:production-caller")
    raw = load_example()
    raw["issued"] = "2020-01-01T00:00:00Z"
    raw["ttl_seconds"] = 60
    signed_old = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start(signed_old, EXEC_KEY, tmp_path / "b", env,
                        adapters={"fix-mismatch": make_ledger(1)})
    ancient = datetime.fromisoformat("2020-01-01T00:00:30+00:00").timestamp()
    assert ex.apply(Intent("fix-mismatch",
                           {"amount": 10.0, "counterparty": "acme", "drift": 5},
                           ancient)) == "refused"
    assert ex.trace.events[-1].payload["reason"] == "ttl-expired"
    assert ex.trace.events[0].payload["clock_source"] == "system:wall"
    ex.close()


def test_v9_zero_work_run_is_not_complete(tmp_path):
    """Audit N5: sealed empty, invariant-only contract. Vacuous truth is not
    completion; absence of work does not satisfy a contract that declares
    effects. The receipt stays truthful — it says 'failed' and why."""
    raw = load_example()
    raw["verify"]["assertions"] = [{"type": "invariant", "ref": "ledger-balanced"}]
    env = make_env()
    signed = authorize(typecheck(parse_contract(raw), env), env, SIGNER_KEY)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                             adapters={"fix-mismatch": make_ledger(1)},
                             clock=Clock(T0), clock_source="test:clock")
    ex.seal()  # no effect, no observation
    receipt = ratify_receipt(signed, ex.trace, INVARIANTS, SIGNER_KEY, env, executor="executor-1")
    assert receipt["status"] == "failed"
    assert receipt["zero_work"] is True
    assert verify_ratification(receipt, env) is True  # a truthful failure is still ratifiable


def test_v9_approval_with_non_finite_expiry_refused(tmp_path):
    """Review R3: NaN/Infinity in an approval fails closed, inside the
    taxonomy — at mint time and at verification time."""
    import math
    env = make_env()
    signed = signed_example(env)
    ex = start_executor(tmp_path, env, signed)
    intent = Intent("fix-mismatch", {"amount": 750.0, "counterparty": "acme", "drift": 5}, T0)
    ex.apply(intent)  # blocked
    with pytest.raises(GVIError, match="GVI-APPROVAL-7"):
        Approval.grant(intent=intent, contract_digest=contract_digest(signed),
                       nonce=signed.contract.nonce,
                       blocked_event_digest=ex.blocked_event_digest(intent),
                       approver="cfo", key=CFO_KEY, approval_id="ap-nan",
                       expires_at=math.nan)
    bad = Approval(approval_id="ap-inf", contract_digest=contract_digest(signed),
                   nonce=signed.contract.nonce, intent_digest=intent.digest(),
                   blocked_event_digest=ex.blocked_event_digest(intent),
                   approver="cfo", expires_at=math.inf, signature="AA==")
    with pytest.raises(GVIError, match="GVI-APPROVAL-7"):
        ex.approve_blocked(intent, bad)


def test_v9_lease_epochs_are_monotonic_across_reclaim(tmp_path):
    """R5/N1 mechanics: the lease file is always parseable, and every
    reclaim increments the fencing epoch the world is fenced with."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    ex1 = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": make_ledger(1)},
                              clock=clock, clock_source="test:clock")
    ex1.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    lease = json.loads(ex1._lease_path.read_text())
    assert lease["epoch"] == 1 and lease["owner"] == "executor-1"
    clock.tick(31)
    ex2 = Executor.resume_test(signed, EXEC_KEY, tmp_path, env,
                               adapters={"fix-mismatch": make_ledger(1)},
                               clock=clock, clock_source="test:clock")
    lease2 = json.loads(ex2._lease_path.read_text())
    assert lease2["epoch"] == 2
    ex2.close()


def test_v9_resume_rechecks_genesis_contract_binding(tmp_path):
    """Review R6: a journal renamed onto another contract's filename does
    not resume — genesis binding is cryptographic, not nominal."""
    from gvi0.executor import _journal_name
    env = make_env()
    signed_a = signed_example(env)
    ex = start_executor(tmp_path, env, signed_a, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.close()
    raw_b = load_example()
    raw_b["nonce"] = "run-2026-07-28-002"
    signed_b = authorize(typecheck(parse_contract(raw_b), env), env, SIGNER_KEY)
    src = next(tmp_path.glob("*.journal"))
    src.replace(tmp_path / _journal_name(signed_b))
    with pytest.raises(GVIError, match="GVI-EXEC-CONTRACT"):
        Executor.resume_test(signed_b, EXEC_KEY, tmp_path, env,
                             adapters={"fix-mismatch": make_ledger(1)},
                             clock=Clock(T0), clock_source="test:clock")


def test_v9_receipt_declares_point_in_time_semantics(tmp_path):
    """Audit N4 (closure by declaration): the signed receipt states what it
    proves — the world as independently observed at observation time, not at
    ratification time."""
    ex = start_executor(tmp_path, ledger=make_ledger(1))
    ex.apply(Intent("fix-mismatch", {"amount": 10.0, "counterparty": "acme", "drift": 5}, T0))
    ex.observe()
    receipt = derive_receipt(ex._contract, ex.trace, INVARIANTS)
    assert receipt["observation_semantics"] == "point-in-time"


def test_v9_death_between_claim_and_genesis_is_reclaimable(tmp_path):
    """C5 death-point: a writer that died after claiming the lease but before
    genesis left only dead bytes; after expiry, a fresh start succeeds."""
    env = make_env()
    signed = signed_example(env)
    clock = Clock(T0)
    ex = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                             adapters={"fix-mismatch": make_ledger(1)},
                             clock=clock, clock_source="test:clock")
    journal = next(tmp_path.glob("*.journal"))
    journal.unlink()  # died between claim and genesis
    del ex
    clock.tick(31)
    ex2 = Executor.start_test(signed, EXEC_KEY, tmp_path, env,
                              adapters={"fix-mismatch": make_ledger(1)},
                              clock=clock, clock_source="test:clock")
    assert ex2.trace.events[0].kind == "run-started"
    ex2.close()
