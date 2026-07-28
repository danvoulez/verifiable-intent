# GVI-0 — Grammar of Verifiable Intent

[![proofs](https://github.com/danvoulez/verifiable-intent/actions/workflows/ci.yml/badge.svg)](https://github.com/danvoulez/verifiable-intent/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Reference implementation, **v0.9 (audit-hardened)**. Executable, not just specified.

**Design axiom:** an intent is *verifiable* iff it compiles to a contract in which every claim the receipt will later make is decidable **before** execution starts. Anything the grammar cannot express cannot be executed; anything it can express can be checked, bounded, and committed.

## Pipeline

```
Command ──parse──▶ Contract ──typecheck──▶ Contract✓ ──Ed25519 sign──▶ Contract✓σ
                        │                                            │
                     T1–T5 fail                              signer: separate principal,
                     reject, fail-loud                       unreachable key, re-runs
                                                             typecheck before signing
                                                                     │
   RatifiedReceipt ◀──ratify── Traceσ,journaled ◀──execute───────────┘
   (signer re-derives +        (hash-chained, per-event attested,
    signs trace digest)         append-only fsync journal)
```

## Typing rules (what "verifiable" means formally)

| Rule | Property | Failure it kills |
|------|----------|------------------|
| **T1** | Closed world: every effect target resolves against `scope` at compile time | Confident execution against a misparse |
| **T2** | Irreversible effects need a `prevention_boundary` the Operator does **not** hold | "Irreversibility" that is convention, not topology |
| **T3** | Repeatable effects require `count`/`sum` aggregate bounds | Twenty individually in-bounds refunds to one counterparty |
| **T4** | Assertions deterministic and total over the declared output schema; invariants from a registry | "Did it work?" answered by model vibes |
| **T5** | Receipt commits to the trace digest; narrative `advisory-only` | An honest log with a lying summary |

## v0.2 hardening over v0.1

| Weakness in v0.1 | Fix in v0.2 |
|---|---|
| HMAC shared secret — the authorizing process held the secret | **Ed25519** (PyNaCl). Private keys exist only inside `authorize`/`ratify`; everyone else verifies with public keys |
| Trace unsigned — operator could fork the chain | **Per-event executor attestation**; the Operator proposes intents but cannot write trace events |
| Receipt forgeable — anyone can compute the fold | **Ratification**: the signer independently re-derives the receipt, compares, signs the trace digest. Unratified = draft |
| TTL declared, never enforced | Intents outside `[issued, issued+ttl]` are **refused and traced** — silent expiry is a fake result |
| Signed contract replayable | **`nonce`** + journal name commits to (contract digest, nonce); a `run-started` genesis event claims the nonce at event zero |
| No crash recovery | **Append-only fsync journal**; `Executor.resume()` re-verifies chain + every attestation before trusting a byte; corrupt journal → `GVI-JOURNAL-CORRUPT` |
| Blocking as runtime interruption | **Lifecycle state machine**: `pending-authority` derived from the verified trace; resume requires a **signed Approval** bound to the exact intent hash from the `escalate_to` principal — not transferable, not reusable |

## v0.3 — the four counterexamples from the adversarial review, closed

| # | Attack (proved against v0.2) | Fix | Regression proof |
|---|---|---|---|
| 1 | Tampered contract executed: `Executor.start()` never checked the signature or re-ran typecheck | `_require_trusted()` at the execution boundary — signature + full typecheck, on start AND resume | `test_ce1` |
| 2 | Ratified receipt could lie: ratification signed only the trace digest, so altered status/counts still verified | Ratification signs the digest of the receipt's **claims**; public verification recomputes over claims | `test_ce2` |
| 3 | Approval bypassed the grammar: no checks for declared effect, prior block, real escalation, or consumption | `approve_blocked()` enforces all four; approvals are single-use and trace-bound | `test_ce3` ×4 |
| 4 | Approved work never completed: every historical `blocked` was permanently blocking | The fold marks blocks **resolved** when the same intent digest is later applied; lifecycle follows | `test_ce4` |

Plus: `requirements.txt` — the documented clean-environment setup is now reproducible.

## v0.6 — the conceptual gap, closed: real effects, independent observation

v0.5 and before proved "the runtime can create a signed account of what it says it applied." v0.6 proves "the declared effect happened, and the output was independently observed."

| Obligation (from the review's constitution) | Mechanism |
|---|---|
| **Real effects** | The Executor never does I/O and never narrates. It *dispatches* to an `EffectAdapter` keyed by effect id (`execute` must be idempotent on `intent_digest`). A contract with no adapter for a declared effect **does not start** (`GVI-EXEC-ADAPTER`) |
| **Independent observation** | `observe()` asks the adapter to read the world back; only outputs with `observed_by` enter verification. `record_output` (caller testimony) is journaled but **quarantined** — perfect testimony on an unobserved run still folds to `failed` |
| **Crash ambiguity** | Write-ahead: `effect-attempt` is journaled *before* the world is touched. On resume, an orphan attempt is reconciled against the world via `adapter.reconcile(intent)` — resolved as `effect-applied` or `effect-void`, never guessed (`GVI-EXEC-AMBIGUOUS` when reconciliation is impossible) |
| **Idempotency** | Two layers: adapters dedupe by intent digest, and the trace itself marks blind retries `effect-duplicate` — counts and sums stay honest |

Adapter failure is evidence, not silence: journaled as `effect-failed`, raised as `GVI-EXEC-EFFECT`, and folded into the receipt's `failures`.

`SimulatedLedger` is the reference adapter — real state, real mutation, real observation, deterministic. Production adapters (a database, a payments API, Mailgun) implement the same three-method protocol; the grammar doesn't change.

Remaining honest boundary: the observer's own trustworthiness. `observed_by` is attestation, not proof of independence — a production deployment should pin observer and executor as separate principals with separate keys, and the ratifier should require that separation. That is policy on top of a now-closed mechanism gap.

## v0.7 — the adversarial audit's ten findings, closed

No new vocabulary. Only invariants.

| # | Finding (proved against v0.6) | Closure | Proof |
|---|---|---|---|
| C1 | Signed contract mutable after start; tampered bounds executed | Executor pins the authorized digest; **every** public transition re-verifies it (`GVI-EXEC-CONTRACT-MUTATED`) | `test_v7_contract_mutated_mid_run_refuses` |
| C2 | Executor/ratifier separation unenforced; signer key could run and ratify | Executor must be a registered principal, distinct by id AND key from actor/signer/approver/operator; genesis binds it; ratifier cross-checks genesis and rejects shared keys | `test_v7_executor_cannot_be_the_signer`, `test_v7_ratifier_cannot_be_executor_key` |
| C3 | "Independent observation" unauthenticated; arbitrary principal string, unsigned | Observations are **signed** by a registered observer principal, distinct from the executor, bound to contract+run+effect+intent set; ratifier verifies every signature | `test_v7_unregistered_observer_rejected`, `test_v7_bad_observation_signature_fails_ratification` |
| H4 | Approvals replayed across contracts/runs | Approvals bind contract digest + nonce + blocked-event digest + expiry + unique id, consumed durably in the trace | `test_v7_approval_does_not_travel_across_runs` |
| H5 | Time was caller testimony (2020 contract executed in 2026) | Injected trusted clock; `decided_at` in every decision event; monotone (`GVI-EXEC-CLOCK`); `intent.at` demoted to event time | `test_v7_caller_time_is_testimony`, `test_v7_clock_backwards_fails_loud` |
| H6 | Unobserved run completed via vacuous `all([])` | Observation cardinality: every effect with applied intents needs ≥1 signed observation, independent of assertion values | `test_v7_vacuous_invariant_cannot_complete_unobserved` |
| H7 | `mismatches="zero"` raised `TypeError` mid-fold | Typed output schemas + total, error-valued evaluation; malformed observation is a signed verification failure, never an exception | `test_v7_malformed_observation_is_failure_not_exception` |
| H8 | `effect.limit` expressible but ignored | Defined and enforced per action (`effect-limit-exceeded`); surface syntax `limit amount max 100 USD` | `test_v7_effect_limit_enforced` |
| H9 | Nonce `sub/../../escaped` escaped the journal dir | Nonce charset confined at parse; filenames derive solely from fixed-length hashes | `test_v7_nonce_cannot_escape_filesystem` |
| M10/M11 | Double-resume re-voided; parser accepted keys the schema rejects | `effect-void` is terminal; strict nested key whitelists everywhere | `test_v7_double_resume_voids_exactly_once`, `test_v7_unknown_nested_key_rejected` |

Packaging: `requirements.txt` pinned to exact versions (`pynacl==1.5.0`, `pytest==9.1.1`); `__version__` now tells the truth (`0.7.0`).

## v0.8 — the third audit's eight findings, closed

No new vocabulary. Only invariants. The obligation matrix, row by row:

| # | Finding (proved against v0.7) | Closure | Proof |
|---|---|---|---|
| C1 | A permissive run's trace ratified as a strict contract — B's evidence labeled with A's name | Ratifier requires exact genesis↔contract binding (digest, name, nonce, signer — `GVI-AUTH-11`); every observation's contract digest, nonce and effect id must bind the same contract | `test_v8_cross_contract_ratification_refused` |
| C2 | Executor identity resolved by key **id**: same label, different key material changed the world | Identity IS the public key: key id AND key material must match a registered principal, checked before any journal or adapter exists (`GVI-EXEC-IDENTITY`) | `test_v8_executor_identity_is_the_public_key` |
| C3 | `effect.on.where` descriptive, not enforced (`drift=0` executed under a `drift>3` contract) | Total admission before write-ahead dispatch: field schema (`undeclared-field`/`missing-field`), `where` evaluated totally (`target-predicate`); every refusal journaled | `test_v8_where_predicate_enforced_at_apply`, `test_v8_undeclared_and_missing_fields_refused` |
| C4 | A stale observation ratified later, unobserved effects | `Executor.seal()`: per effect, the latest signed observation set must equal the applied set (`GVI-EXEC-UNOBSERVED`); `run-sealed` is terminal and survives recovery (`GVI-EXEC-SEALED`); ratifier requires seal + set equality (`GVI-AUTH-12`) | `test_v8_stale_observation_cannot_seal_run`, `test_v8_seal_survives_recovery`, `test_v8_unsealed_run_cannot_be_ratified` |
| C5 | Competing resumptions both affected the world and forked the journal | Durable single-writer lease (owner + instance + expiry, atomic `O_EXCL` claim, renewal per transition, expiry-based reclamation — `GVI-EXEC-LEASE`); compare-and-swap on the tail digest inside `Trace.append` (`GVI-EXEC-FORK`) | `test_v8_concurrent_writer_lease_and_expiry`, `test_v8_displaced_writer_cannot_append`, `test_v8_trace_append_detects_fork` |
| H6 | "Trusted clock" was an unverified caller dependency (2020 contract revived with a 2020 clock) | Time authority belongs to the runtime boundary: runtime-owned clocks identify as `system:*`; injected clocks must identify as `test:*` and are bound into genesis; the source cannot change mid-run (`GVI-EXEC-CLOCK-SOURCE`) | `test_v8_injected_clock_must_identify_as_test`, `test_v8_runtime_owned_clock_binds_system_source` |
| H7 | NaN bypassed limits and bounds (`NaN > max` is False) and stayed ratifiable | Non-finite numbers refused at intent admission (`non-finite-number`, before the digest) and at contract parse; canonical JSON is `allow_nan=False` everywhere — comparisons fail closed | `test_v8_non_finite_numbers_refused_at_admission`, `test_v8_non_finite_contract_literal_rejected` |
| M8 | A torn journal record escaped the taxonomy (raw `JSONDecodeError`) | Framing rule: committed = newline-terminated. A torn tail is truncated (fsync'd), recovery continues at the committed prefix, and the journal is appendable again; corruption of a committed record is always `GVI-JOURNAL-CORRUPT` | `test_v8_torn_tail_discarded_committed_corruption_loud` |

Reproducibility: `requirements.txt` now pins **minimum** versions (`pynacl>=1.5.0`, `pytest>=8.0`) — exact pins alone do not prove reproducibility (the audit's package index carried no `pynacl==1.5.0`), and security fixes must be able to flow. The CI matrix plus the proof corpus are the evidence. **93 proofs.**

## v0.9 — the fused review round: internal R1-R7 + external N1-N6, closed

Two independent reviews of v0.8 converged on one finding and complemented
each other on eleven more. All closed without new grammar vocabulary. The
pattern this round named: *every audit kills a failure class in one location
and the class migrates to the adjacent one* — so this round hunted classes.

| # | Finding | Closure | Proof |
|---|---|---|---|
| N1/R2 | Lease expiry mid-dispatch: journal said `effect-void`, world said applied — invisible to ratification | **Fencing token**: every lease claim increments an epoch; adapters receive it and the WORLD rejects stale owners before mutating (`SimulatedLedger` demonstrates). Plus heartbeat renewals around dispatch, atomic lease rewrites, and the audit's five death-point tests | `test_v9_stale_fencing_token_cannot_change_world`, `test_v9_lease_epochs_are_monotonic_across_reclaim`, `test_v9_death_between_claim_and_genesis_is_reclaimable` |
| N2 | One Ed25519 key registered under two labels (signer + executor) authorized, executed and self-ratified | Key-material uniqueness enforced by **bytes**, not labels, at all three boundaries: authorize, execution, ratification (`GVI-EXEC-SEPARATION` / `GVI-AUTH-10`) | `test_v9_same_key_material_two_labels_refused`, `test_v9_aliased_topology_refused_at_authorize`, `test_v9_aliased_topology_refused_at_ratify` |
| R1 | Raw `TypeError` escaped at escalation/bounds for caller-controlled field types; `bool` silently coerced to `1.0` | Grammar-derived numeric domains: fields used numerically (sum bounds, limit, numeric-literal predicates) must be finite non-bool numbers (`non-numeric-field`); escalation evaluated totally (`escalation-predicate`) | `test_v9_non_numeric_fields_refused_totally`, `test_v9_escalation_predicate_evaluated_totally` |
| N3 | `test:*` was a naming convention, not an authority — production callers could still inject a 2020 clock | **The production constructors take no clock at all.** Injected time exists only in `start_test`/`resume_test`, whose names are the incident report | `test_v9_production_constructor_has_no_clock` |
| N4 | Evidence could age between observation and seal (external actor changes the world) | Closure by declaration: the signed receipt carries `observation_semantics: "point-in-time"` — it attests the world as observed, and says so | `test_v9_receipt_declares_point_in_time_semantics` |
| N5 | A sealed empty run ratified `complete` (vacuous `all([])`) | Zero applied effects ⇒ status `failed` with `zero_work: true`. Absence of work does not satisfy a contract that declares effects | `test_v9_zero_work_run_is_not_complete` |
| R3 | `expires_at=NaN` in an approval failed open, then escaped as raw `ValueError` | Approval expiry validated for finiteness at mint and at verification (`GVI-APPROVAL-7`) | `test_v9_approval_with_non_finite_expiry_refused` |
| R5 | Lease renewal was a non-atomic rewrite | Temp file + fsync + `os.replace`; a crash mid-renewal leaves no torn lease | covered by epoch/lease proofs |
| R6 | Resume bound the contract via a 64-bit filename only | `resume` re-checks genesis contract digest, name, nonce and signer (`GVI-EXEC-CONTRACT`) | `test_v9_resume_rechecks_genesis_contract_binding` |
| N6 | `requirements.txt` loosened but `pyproject.toml` still exact-pinned (contradictory policy) | One policy: supported **range** in metadata (`pynacl>=1.5.0`, `pytest>=8.0`), tested **resolved set** in `requirements-lock.txt` | this repo |

**106 proofs.**

## v0.4 — dynamic T2: prevention boundaries as a living property

v0.3 checked T2 against a frozen snapshot at typecheck time. That answer decays: the Operator can **gain** a capability after signing, and the contract would look safe on paper while the topology had already collapsed.

| Piece | Property |
|---|---|
| `CapabilityGrant` | A capability is a **signed, expiring artifact** issued by an authority — never a mutable flag. Forged grants fail loud at admission (`GVI-CAP-1`) |
| `GrantRegistry.holds(principal, cap, at)` | Live consultation: grants activate and expire in time; revocation is explicit |
| Executor start/resume | Re-checks every irreversible effect's boundary against the live world — the static snapshot no longer suffices (`GVI-EXEC-BOUNDARY`) |
| Per intent | An irreversible intent is **refused and traced** (`prevention-boundary-compromised`) the moment the Operator holds the boundary at intent time |
| Lifecycle | New state `COMPROMISED`: a collapsed topology is a visible state, distinct from `EXPIRED` |
| Scope of constraint | Reversible/compensatable effects are untouched — dynamic T2 guards only what evidence cannot repair |

Proofs: grant predating issuance blocks at start · mid-run grant refuses the next intent and flips lifecycle to `COMPROMISED` · expired grant does not compromise · revocation restores execution · forged grant dies at admission · reversible effects unaffected.

## v0.5 — the surface language: text compiles to the wire

The textual grammar from the original draft now exists as a real language (`examples/reconcile-payments.gvi`). One rule governs it: **the parser emits wire JSON and invents no semantics of its own.** Typing T1–T5 judges the result exactly as if the JSON had been written by hand — the surface is not a bypass.

```
contract reconcile-payments
actor accounting-ops
issued 2026-07-28T00:00:00Z
ttl 4h
nonce run-2026-07-28-001

scope
closure ledger/daily fields entries, amount, counterparty, date, drift

effect fix-mismatch
on ledger/daily.entries where drift > 3
class compensatable by reverse-entry
repeatable true

bounds
sum(amount) max 5000 USD per 24h
...
```

- Full predicate algebra: `and` / `or` / `not` / parens / `in [a, b]` lists, recursive descent, emits wire predicates
- Durations: `300`, `30m`, `4h`, `7d` → seconds
- **Silence is not a default**: `nonce`, `repeatable`, and `signer` must be written; T5 is enforced *in the language* (`narrative authoritative` is a syntax error, not a policy violation)
- Errors fail loud with line numbers: `GVI-SURFACE: line 7: bad duration 'forever'`
- Proof of equivalence: `compile_surface(reconcile-payments.gvi) == reconcile-payments.json`, and the full pipeline runs from text to ratified receipt

## Layout

```
gvi/
├── schema/gvi-contract.schema.json   # wire encoding (draft 2020-12, + nonce)
├── gvi0/
│   ├── errors.py                     # fail-loud taxonomy, stable codes
│   ├── crypto.py                     # Ed25519 keypairs, sign/verify
│   ├── contract.py                   # parse + structural validation, Environment, PrincipalKey
│   ├── typecheck.py                  # T1–T5
│   ├── authority.py                  # §3.1 authorize + §3.3 ratify/verify_ratification
│   ├── trace.py                      # attested hash-chain + durable journal + recovery
│   ├── executor.py                   # bounds, TTL, replay, approval resume, dynamic T2
│   ├── lifecycle.py                  # state machine derived from the trace
│   ├── registry.py                   # signed capability grants, live holds()
│   ├── surface.py                    # textual grammar -> wire JSON (recursive descent)
│   └── effects.py                    # EffectAdapter protocol + SimulatedLedger
├── examples/reconcile-payments.json  # the worked example (wire)
├── examples/reconcile-payments.gvi   # the worked example (surface)
└── tests/test_gvi0.py                # 78 proofs
```

## Usage

```python
import json
from pathlib import Path
from gvi0 import (Environment, Executor, Intent, PrincipalKey, approve_blocked,
                  authorize, generate, parse_contract, ratify_receipt, typecheck,
                  verify_ratification)

signer_key = generate("key-policy-engine")    # held by the policy engine
exec_key   = generate("key-executor")         # held by the executor runtime

env = Environment(
    closures=frozenset({"ledger/daily"}),
    invariants=frozenset({"ledger-balanced"}),
    operator="operator-1",
    operator_capabilities=frozenset({"ledger:write"}),
    operator_reachable_key_ids=frozenset({"key-operator"}),
    principals={
        "policy-engine": PrincipalKey(signer_key.key_id, signer_key.verify_key),
        "executor-1":    PrincipalKey(exec_key.key_id, exec_key.verify_key),
        "cfo":           PrincipalKey(cfo_key.key_id, cfo_key.verify_key),
    },
)

raw = json.load(open("examples/reconcile-payments.json"))
signed = authorize(typecheck(parse_contract(raw), env), env, signer_key)

# Real effects require registered adapters (the Executor executes; it does
# not narrate). Observations are signed by an independent observer principal.
ledger = SimulatedLedger(mismatched_entries=2, observer_key=observer_key)

ex = Executor.start(signed, exec_key, Path("./journals"), env,
                    adapters={"fix-mismatch": ledger})
ex.apply(Intent("fix-mismatch",
                {"amount": 120.0, "counterparty": "acme", "drift": 5}, at=T0))

ex.observe()   # independent, signed observation of the world
ex.seal()      # terminal closure: observation set == applied set, forever
ex.close()     # release the single-writer lease

receipt = ratify_receipt(signed, ex.trace, INVARIANTS, signer_key, env, executor="executor-1")
assert verify_ratification(receipt, env)   # public: anyone can check

# crash? resume from the verified journal — bounds state is rebuilt, not
# remembered; a dead writer's lease is reclaimed only after expiry
resumed = Executor.resume(signed, exec_key, Path("./journals"), env)
```

## Error codes

`GVI-STRUCT` wire format · `GVI-T1` scope · `GVI-T2a/b/c` irreversibility · `GVI-T3` aggregate bounds · `GVI-T4a/b` verification · `GVI-T5` narrative quarantine · `GVI-AUTH-1..12` authority/ratification/binding/closure · `GVI-EXEC-1/BOUND/TTL/REPLAY` runtime · `GVI-EXEC-CONTRACT(-MUTATED)` contract pinning · `GVI-EXEC-IDENTITY/SEPARATION` principals · `GVI-EXEC-LEASE/FORK` single-writer · `GVI-EXEC-CLOCK(-SOURCE)` time authority · `GVI-EXEC-SEALED/UNOBSERVED` terminal closure · `GVI-EXEC-ADAPTER/EFFECT/AMBIGUOUS` real effects · `GVI-APPROVAL-1..7` escalation resume · `GVI-CAP-1` capability grants · `GVI-SURFACE` language · `GVI-JOURNAL-CORRUPT` committed-record corruption

## What the grammar deliberately cannot express

Open-ended scope · unbounded repetition · self-signed authority · model-judged success · a receipt that says something the trace doesn't · a run outside its time window · a second run of the same contract · a blocked action resumed without signed authority.

## Install

```bash
pip install -e ".[dev]"        # or: pip install -r requirements.txt
python3 -m pytest tests/ -q    # expect: 106 passed, zero warnings
```

Runtime dependency: `pynacl` (Ed25519). Everything else is stdlib.

## License

Apache-2.0 — see [LICENSE](LICENSE). Attribution and patent protection
included; if you build on this, the notices travel with it.
