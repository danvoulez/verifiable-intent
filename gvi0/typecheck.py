"""GVI-0 typing rules T1-T5. These are the semantics that make an intent
'verifiable': anything the grammar cannot express cannot pass here.

  T1  closed world: every effect target resolves against scope at compile time
  T2  no naked irreversibles: irreversible effects need a prevention boundary
      the Operator does not hold
  T3  aggregation mandatory: repeatable effects require count/sum bounds
  T4  verification totality: assertions are deterministic and total over the
      declared output schema; nothing model-judged
  T5  narrative quarantine: the artifact of record is the trace digest
"""

from __future__ import annotations

from typing import Any

from .contract import Contract, Environment, output_field_names
from .errors import (
    GVIBoundsError,
    GVIIrreversibleError,
    GVIReceiptSpecError,
    GVIScopeError,
    GVIVerifyError,
)


def _predicate_fields(pred: dict[str, Any]) -> set[str]:
    if "and" in pred or "or" in pred:
        children = pred.get("and") or pred.get("or")
        out: set[str] = set()
        for c in children:
            out |= _predicate_fields(c)
        return out
    if "not" in pred:
        return _predicate_fields(pred["not"])
    return {pred["field"]}


def _t1_closed_world(c: Contract, env: Environment) -> None:
    closures = {cl["ref"]: set(cl["fields"]) for cl in c.scope["closures"]}
    for ref in closures:
        if ref not in env.closures:
            raise GVIScopeError(f"scope closure '{ref}' does not exist in this world")
    for e in c.effects:
        on = e["on"]
        if on["closure"] not in closures:
            raise GVIScopeError(
                f"effect '{e['id']}' targets closure '{on['closure']}' outside declared scope "
                f"{sorted(closures)}"
            )
        if on["path"] not in closures[on["closure"]]:
            raise GVIScopeError(
                f"effect '{e['id']}' targets path '{on['path']}' not declared in closure "
                f"'{on['closure']}' fields {sorted(closures[on['closure']])}"
            )
        if "where" in on:
            unknown = _predicate_fields(on["where"]) - closures[on["closure"]]
            if unknown:
                raise GVIScopeError(
                    f"effect '{e['id']}' predicate references undeclared fields {sorted(unknown)}"
                )
        if "limit" in e and e["limit"]["field"] not in closures[on["closure"]]:
            raise GVIScopeError(
                f"effect '{e['id']}' limit field '{e['limit']['field']}' not declared in closure "
                f"'{on['closure']}'"
            )


def _t2_no_naked_irreversibles(c: Contract, env: Environment) -> None:
    for e in c.effects:
        if e["class"] != "irreversible":
            continue
        boundary = e.get("prevention_boundary")
        if not boundary:
            raise GVIIrreversibleError(
                "GVI-T2a",
                f"effect '{e['id']}' is irreversible but names no prevention_boundary",
            )
        if boundary in env.operator_capabilities:
            raise GVIIrreversibleError(
                "GVI-T2b",
                f"effect '{e['id']}' prevention_boundary '{boundary}' is reachable by operator "
                f"'{env.operator}'; irreversibility must be topological, not conventional",
            )
    for e in c.effects:
        if e["class"] == "compensatable" and not e.get("compensated_by"):
            raise GVIIrreversibleError(
                "GVI-T2c",
                f"effect '{e['id']}' is compensatable but names no compensating action",
            )


def _t3_aggregation_mandatory(c: Contract, _env: Environment) -> None:
    has_count_or_sum = any(b["metric"] in ("count", "sum") for b in c.bounds)
    for e in c.effects:
        if e["repeatable"] and not has_count_or_sum:
            raise GVIBoundsError(
                f"effect '{e['id']}' is repeatable but the contract carries no count/sum "
                f"aggregate bound; per-action permission cannot bound composition"
            )


def _t4_verification_totality(c: Contract, env: Environment) -> None:
    out_fields = set(output_field_names(c.verify))
    for a in c.verify["assertions"]:
        if a["type"] == "delta":
            if a["field"] not in out_fields:
                raise GVIVerifyError(
                    "GVI-T4a",
                    f"delta assertion references field '{a['field']}' not in output schema "
                    f"{sorted(out_fields)}",
                )
        elif a["type"] == "predicate":
            unknown = _predicate_fields(a["expr"]) - out_fields
            if unknown:
                raise GVIVerifyError(
                    "GVI-T4a",
                    f"predicate assertion references fields {sorted(unknown)} not in output "
                    f"schema {sorted(out_fields)}",
                )
        elif a["type"] == "invariant":
            if a["ref"] not in env.invariants:
                raise GVIVerifyError(
                    "GVI-T4b",
                    f"invariant '{a['ref']}' is not in the deterministic invariant registry; "
                    f"verification must be computable without the model",
                )


def _t5_narrative_quarantine(c: Contract, _env: Environment) -> None:
    # Structural layer already pins commits_to == 'trace-digest'. Here we pin
    # the semantic: narrative, if present, is never the artifact of record.
    if c.receipt.get("narrative", "advisory-only") != "advisory-only":
        raise GVIReceiptSpecError(
            "receipt narrative must be advisory-only; the artifact of record is the "
            "deterministic fold over the signed trace"
        )


def typecheck(c: Contract, env: Environment) -> Contract:
    """Run all typing rules. Returns the contract unchanged on success;
    raises the first violation, fail-loud, with a stable code."""
    _t1_closed_world(c, env)
    _t2_no_naked_irreversibles(c, env)
    _t3_aggregation_mandatory(c, env)
    _t4_verification_totality(c, env)
    _t5_narrative_quarantine(c, env)
    return c
