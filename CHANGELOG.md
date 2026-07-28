# Changelog

All notable changes to GVI-0. The versioning principle: every bump closes a
named, adversarially-demonstrated failure mode — never a feature for its own
sake.

## [0.9.0] — 2026-07-28 — fused review round (internal R1-R7 + external N1-N6)

Two independent reviews of v0.8, thirteen distinct findings between them,
closed without new grammar vocabulary. 106 proofs.

- **N1/R2** Fencing token: every lease claim increments an epoch passed into
  adapters; the WORLD rejects mutations from stale owners — the journal/world
  divergence ("void" vs applied) is dead. Heartbeat renewals around dispatch;
  the audit's five death-point tests are named and covered
- **N2** Key-material uniqueness by BYTES at authorize, execution and
  ratification (`GVI-EXEC-SEPARATION` / `GVI-AUTH-10`) — one key can no
  longer wear signer and executor labels at once
- **R1** Grammar-derived numeric domains at admission (`non-numeric-field`)
  and total escalation evaluation (`escalation-predicate`) — no raw
  TypeError, no silent bool coercion
- **N3** Production constructors (`start`/`resume`) take no clock parameter
  at all; injected time exists only in `start_test`/`resume_test`
- **N4** Receipts declare `observation_semantics: "point-in-time"` — they
  attest the world as observed, and say so
- **N5** Zero applied effects ⇒ `failed` with `zero_work: true`; vacuous
  satisfaction is not completion
- **R3** Approval expiry finiteness at mint and verification
  (`GVI-APPROVAL-7`)
- **R5** Atomic lease rewrites (temp + fsync + rename)
- **R6** `resume` re-checks genesis contract digest/name/nonce/signer
  (`GVI-EXEC-CONTRACT`)
- **N6** One dependency policy: supported range in metadata, tested resolved
  set in `requirements-lock.txt`

## [0.8.0] — 2026-07-28 — third audit, eight findings closed

Eight counterexamples from the v0.7 adversarial audit, closed without new
vocabulary. 93 proofs.

- **C1** Ratification requires exact genesis↔contract binding (digest, name,
  nonce, signer) and per-observation contract/nonce/effect binding
  (`GVI-AUTH-11`) — a permissive run can no longer be ratified as a
  restrictive contract
- **C2** Executor identity IS the public key: key id and key material must
  both match a registered principal, before any journal or adapter exists
  (`GVI-EXEC-IDENTITY`)
- **C3** `effect.on.where` is enforced, not described: total admission
  validates the intent field schema (`undeclared-field`, `missing-field`)
  and evaluates the target predicate (`target-predicate`) before write-ahead
  dispatch; every refusal journaled
- **C4** `Executor.seal()` — terminal, durable closure: per effect, the
  latest signed observation set must equal the applied intent set
  (`GVI-EXEC-UNOBSERVED`); post-seal transitions raise `GVI-EXEC-SEALED`;
  ratification requires the seal and re-derives set equality (`GVI-AUTH-12`)
- **C5** Single-writer lease (owner + instance + expiry, atomic `O_EXCL`
  claim, renewal per transition, expiry-based reclamation —
  `GVI-EXEC-LEASE`) plus compare-and-swap on the journal tail digest in
  `Trace.append` (`GVI-EXEC-FORK`); competing writers can no longer both
  affect the world
- **H6** Time authority is part of the trusted runtime boundary:
  runtime-owned clocks identify as `system:*`; injected clocks must identify
  as `test:*` and are bound into genesis; the source cannot change mid-run
  (`GVI-EXEC-CLOCK-SOURCE`)
- **H7** Numeric totality: non-finite numbers refused at contract parse and
  at intent admission (`non-finite-number`, before the digest); canonical
  JSON is `allow_nan=False` everywhere — comparisons fail closed
- **M8** Framed journal recovery: committed = newline-terminated; a torn
  tail is truncated (fsync'd) and recovery continues at the committed prefix
  with the journal appendable again; corruption of a committed record is
  always `GVI-JOURNAL-CORRUPT`
- Reproducibility: `requirements.txt` pins minimum versions
  (`pynacl>=1.5.0`, `pytest>=8.0`) instead of exact releases — exact pins
  alone do not prove reproducibility, and security fixes must flow

## [0.7.0] — 2026-07-28 — audit-hardened

Ten findings from an independent adversarial audit, closed without new
vocabulary:

- **C1** Executor pins the authorized contract digest; every public
  transition re-verifies it (`GVI-EXEC-CONTRACT-MUTATED`)
- **C2** Executor must be a registered principal, distinct by id and key;
  genesis event binds executor identity; ratifier cross-checks and rejects
  shared keys (`GVI-EXEC-SEPARATION`, `GVI-EXEC-IDENTITY`, `GVI-AUTH-8/10`)
- **C3** Observations are signed by registered observer principals, bound to
  contract+run+effect+intent set; ratifier verifies each (`GVI-EXEC-OBSERVER`,
  `GVI-AUTH-9`)
- **H4** Approvals bind contract digest + nonce + blocked-event digest +
  expiry + unique id; consumption durable in the trace (`approval-consumed`)
- **H5** Injected trusted clock; `decided_at` recorded in every decision
  event; monotone (`GVI-EXEC-CLOCK`); caller time demoted to event time
- **H6** Completion requires observation cardinality per effect — vacuous
  truth is not verification (`unobserved_effects`)
- **H7** Typed output schemas; total, error-valued evaluation — malformed
  observations are signed verification failures, never exceptions
- **H8** `effect.limit` defined and enforced per action
- **H9** Nonce charset confined; journal filenames derive solely from hashes
- **M10/M11** `effect-void` terminal; strict nested-key parsing matches the
  published JSON Schema exactly

Packaging: exact pinned requirements; `__version__` truthful.

## [0.6.0] — 2026-07-28 — real effects

- `EffectAdapter` protocol (`execute`/`observe`/`reconcile`): the Executor
  dispatches, never narrates; undeclared execution routes refuse start
- Independent observation: only adapter-observed outputs enter verification;
  caller testimony quarantined
- Write-ahead `effect-attempt`; crash reconciliation against the world by
  intent digest (`effect-void`)
- Idempotency at adapter and trace level (`effect-duplicate`)

## [0.5.0] — 2026-07-28 — surface language

- Textual grammar compiles to wire JSON; parser invents no semantics
- Full predicate algebra; typed durations; line-numbered errors
  (`GVI-SURFACE`); T5 enforced in the language

## [0.4.0] — 2026-07-28 — dynamic T2

- `CapabilityGrant`: signed, expiring capability artifacts; `GrantRegistry`
  consulted at start/resume and per intent; lifecycle state `COMPROMISED`

## [0.3.0] — 2026-07-28 — adversarial fixes

- Four review counterexamples closed: executor verifies signatures at the
  boundary; ratification binds receipt claims; approvals gated by
  grammar/block/consumption; blocked→applied resolution in the fold

## [0.2.0] — 2026-07-28 — hardened

- Ed25519 throughout (HMAC shared secrets removed); per-event executor
  attestation; TTL enforced; replay protection via nonce + genesis;
  append-only fsync journal with crash recovery; lifecycle state machine

## [0.1.0] — 2026-07-28 — reference implementation

- Initial executable release: typing rules T1–T5, signer separation,
  hash-chained trace, deterministic receipt fold, worked example, 18 proofs
