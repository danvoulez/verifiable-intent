# Contributing

GVI-0 is a reference implementation of a trust grammar. Contributions are
welcome under one governing rule:

> **No new vocabulary without a closed invariant.** Every feature must
> either make a previously expressible failure mode ungrammatical, or ship
> with a proof (a failing-then-passing test) demonstrating why it cannot
> weaken an existing one.

## Ground rules

- **Fail loud.** Silent degradation is a bug worse than a crash. Every
  rejection carries a stable error code (`GVI-*`) and a human detail.
- **Determinism.** Same trace → byte-identical receipt. No wall-clock reads
  inside decision logic (decision time is injected), no ambient randomness.
- **Core/edge separation.** The Executor never does I/O; effects live behind
  the `EffectAdapter` protocol. The parser emits wire JSON and invents no
  semantics.
- **Tests are proofs.** Name the failure mode your test kills. If a change
  breaks a proof, the change is wrong until the proof itself is shown wrong
  in writing (in the PR description).

## Setup

```bash
pip install -e ".[dev]"
python3 -m pytest tests/ -q   # expect: 78 passed
```

## PR checklist

- [ ] `pytest` fully green, zero warnings
- [ ] New behavior has a named proof; new error paths have stable codes
- [ ] `CHANGELOG.md` entry under the next version
- [ ] No semantic divergence between `schema/gvi-contract.schema.json` and
      `gvi0/contract.py` (they must mean the same thing — audit M11)
- [ ] `README.md` updated if the trust claims changed
