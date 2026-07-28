"""GVI-0 contract: parsing, structural validation, and the validation Environment.

v0.2: contracts carry a `nonce` (replay protection) and the Environment works
with public key material only — reachability is expressed over key ids.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from .errors import GVIStructError

_ALLOWED_PRED_OPS = {"==", "!=", "<", "<=", ">", ">=", "in", "not-in"}
_ALLOWED_FIELD_TYPES = {"number", "integer", "string", "boolean", "any"}
_NONCE_RE = re.compile(r"[A-Za-z0-9._-]+")

# Strict nested key whitelists: the runtime parser and the published JSON
# Schema must mean the same thing (audit M11). Unknown nested keys fail loud.
_EFFECT_KEYS = {"id", "on", "class", "compensated_by", "prevention_boundary", "repeatable", "limit"}
_TARGET_KEYS = {"closure", "path", "where"}
_LIMIT_KEYS = {"field", "max", "unit"}
_BOUND_KEYS = {"metric", "field", "max", "per"}
_CLOSURE_KEYS = {"ref", "fields"}
_AUTHORITY_KEYS = {"policy", "signer", "escalate"}
_ESCALATE_KEYS = {"when", "to"}
_VERIFY_KEYS = {"over", "assertions"}
_OVER_KEYS = {"name", "fields"}
_RECEIPT_KEYS = {"commits_to", "narrative"}

_CONTRACT_FIELDS = {
    "contract", "actor", "issued", "ttl_seconds", "nonce", "scope",
    "effects", "bounds", "authority", "verify", "receipt",
}


@dataclass(frozen=True)
class PrincipalKey:
    """Public identity of a principal. Private key material never appears here."""
    key_id: str
    verify_key: str  # base64 Ed25519 public key


@dataclass(frozen=True)
class Environment:
    """The world a contract is validated against.

    closures:                      namespaces that exist (T1)
    invariants:                    deterministic invariant registry (T4)
    operator:                      principal id of the Operator process
    operator_capabilities:         capabilities the Operator holds (T2)
    operator_reachable_key_ids:    signing-key ids the Operator can address (§3.1)
    principals:                    principal id -> public key, for signers/executors/approvers
    """
    closures: frozenset[str]
    invariants: frozenset[str]
    operator: str
    operator_capabilities: frozenset[str]
    operator_reachable_key_ids: frozenset[str]
    principals: dict[str, PrincipalKey]


@dataclass(frozen=True)
class Contract:
    raw: dict[str, Any]
    name: str = field(init=False)
    actor: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", self.raw["contract"])
        object.__setattr__(self, "actor", self.raw["actor"])

    @property
    def nonce(self) -> str:
        return self.raw["nonce"]

    @property
    def scope(self) -> dict[str, Any]:
        return self.raw["scope"]

    @property
    def effects(self) -> list[dict[str, Any]]:
        return self.raw["effects"]

    @property
    def bounds(self) -> list[dict[str, Any]]:
        return self.raw["bounds"]

    @property
    def authority(self) -> dict[str, Any]:
        return self.raw["authority"]

    @property
    def verify(self) -> dict[str, Any]:
        return self.raw["verify"]

    @property
    def receipt(self) -> dict[str, Any]:
        return self.raw["receipt"]


def _strict_keys(obj: Any, allowed: set[str], where: str) -> None:
    if not isinstance(obj, dict):
        raise GVIStructError(f"{where}: must be an object")
    unknown = set(obj.keys()) - allowed
    if unknown:
        raise GVIStructError(f"{where}: unknown fields {sorted(unknown)}")


def find_shared_principal_key(env: "Environment") -> tuple[str, str] | None:
    """Audit N2: separation by LABEL is fictional when two roles hold the same
    key material. Returns the first pair of principals sharing public-key
    bytes, or None when every registered principal owns a distinct key."""
    seen: dict[str, str] = {}
    for pid, pk in env.principals.items():
        if pk.verify_key in seen:
            return (seen[pk.verify_key], pid)
        seen[pk.verify_key] = pid
    return None


def output_field_names(verify: dict[str, Any]) -> list[str]:
    """Field names of the verification subject, typed or legacy-string."""
    return [f if isinstance(f, str) else f["name"] for f in verify["over"]["fields"]]


def output_field_types(verify: dict[str, Any]) -> dict[str, str]:
    """Field -> type. Legacy string fields are 'any' (documented weakness:
    new contracts should declare types; totality checks only apply to typed
    fields)."""
    out: dict[str, str] = {}
    for f in verify["over"]["fields"]:
        if isinstance(f, str):
            out[f] = "any"
        else:
            out[f["name"]] = f["type"]
    return out


def _check_field_entry(f: Any, where: str) -> None:
    if isinstance(f, str):
        if not f:
            raise GVIStructError(f"{where}: empty field name")
        return
    _strict_keys(f, {"name", "type"}, where)
    if not isinstance(f.get("name"), str) or not f["name"]:
        raise GVIStructError(f"{where}: typed field needs a name")
    if f.get("type") not in _ALLOWED_FIELD_TYPES:
        raise GVIStructError(
            f"{where}: type must be one of {sorted(_ALLOWED_FIELD_TYPES)}, got '{f.get('type')}'")


def _check_predicate_shape(pred: Any, where: str) -> None:
    if not isinstance(pred, dict):
        raise GVIStructError(f"{where}: predicate must be an object")
    keys = set(pred.keys())
    if keys == {"and"} or keys == {"or"}:
        children = pred[next(iter(keys))]
        if not isinstance(children, list) or len(children) < 2:
            raise GVIStructError(f"{where}: '{next(iter(keys))}' needs >= 2 children")
        for i, child in enumerate(children):
            _check_predicate_shape(child, f"{where}.{next(iter(keys))}[{i}]")
    elif keys == {"not"}:
        _check_predicate_shape(pred["not"], f"{where}.not")
    elif keys == {"field", "op", "value"}:
        if pred["op"] not in _ALLOWED_PRED_OPS:
            raise GVIStructError(f"{where}: op '{pred['op']}' not in {sorted(_ALLOWED_PRED_OPS)}")
    else:
        raise GVIStructError(f"{where}: malformed predicate keys {sorted(keys)}")


def _require_finite(obj: Any, where: str) -> None:
    """H7: every numeric literal in the contract must be finite. NaN/Infinity
    fail every comparison, so admitting them anywhere is a fail-open."""
    if isinstance(obj, float) and not math.isfinite(obj):
        raise GVIStructError(
            f"{where}: non-finite number; NaN and Infinity are not numbers this "
            f"grammar admits")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _require_finite(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _require_finite(v, f"{where}[{i}]")


def parse_contract(raw: Any) -> Contract:
    """Structural validation only. Typing rules T1-T5 live in typecheck.py."""
    if not isinstance(raw, dict):
        raise GVIStructError("contract must be a JSON object")
    unknown = set(raw.keys()) - _CONTRACT_FIELDS
    if unknown:
        raise GVIStructError(f"unknown fields: {sorted(unknown)}")
    missing = [k for k in sorted(_CONTRACT_FIELDS) if k not in raw]
    if missing:
        raise GVIStructError(f"missing fields: {missing}")
    _require_finite(raw, "contract")

    if not isinstance(raw["ttl_seconds"], int) or raw["ttl_seconds"] <= 0:
        raise GVIStructError("ttl_seconds must be a positive integer")
    if not isinstance(raw["nonce"], str) or not raw["nonce"]:
        raise GVIStructError("nonce must be a non-empty string (replay protection)")
    if not _NONCE_RE.fullmatch(raw["nonce"]):
        raise GVIStructError(
            "nonce charset is [A-Za-z0-9._-]; user-controlled text must never become a path")

    _strict_keys(raw["scope"], {"closures"}, "scope")
    closures = raw["scope"].get("closures")
    if not isinstance(closures, list) or not closures:
        raise GVIStructError("scope.closures must be a non-empty array")
    for c in closures:
        _strict_keys(c, _CLOSURE_KEYS, "scope.closure")
        if not isinstance(c.get("ref"), str) or not isinstance(c.get("fields"), list) or not c["fields"]:
            raise GVIStructError("each scope closure needs 'ref' and non-empty 'fields'")

    effects = raw["effects"]
    if not isinstance(effects, list) or not effects:
        raise GVIStructError("effects must be a non-empty array")
    for e in effects:
        _strict_keys(e, _EFFECT_KEYS, f"effect '{e.get('id')}'")
        for k in ("id", "on", "class", "repeatable"):
            if k not in e:
                raise GVIStructError(f"effect missing '{k}'")
        if e["class"] not in ("reversible", "compensatable", "irreversible"):
            raise GVIStructError(f"effect '{e.get('id')}': bad class '{e['class']}'")
        if not isinstance(e["repeatable"], bool):
            raise GVIStructError(f"effect '{e.get('id')}': repeatable must be boolean")
        if "limit" in e:
            _strict_keys(e["limit"], _LIMIT_KEYS, f"effect '{e['id']}'.limit")
            for k in _LIMIT_KEYS:
                if k not in e["limit"]:
                    raise GVIStructError(f"effect '{e['id']}'.limit missing '{k}'")
            if not isinstance(e["limit"]["max"], (int, float)) or e["limit"]["max"] <= 0:
                raise GVIStructError(f"effect '{e['id']}'.limit.max must be a positive number")
        on = e["on"]
        _strict_keys(on, _TARGET_KEYS, f"effect '{e['id']}'.on")
        if not isinstance(on.get("closure"), str) or not isinstance(on.get("path"), str):
            raise GVIStructError(f"effect '{e.get('id')}': 'on' needs closure and path")
        if "where" in on:
            _check_predicate_shape(on["where"], f"effect '{e['id']}'.on.where")

    for b in raw["bounds"]:
        _strict_keys(b, _BOUND_KEYS, "bound")
        if b.get("metric") not in ("count", "sum", "distinct"):
            raise GVIStructError(f"bound metric must be count|sum|distinct, got '{b.get('metric')}'")
        if b["metric"] in ("sum", "distinct") and not b.get("field"):
            raise GVIStructError(f"bound metric '{b['metric']}' requires 'field'")
        if not isinstance(b.get("max"), (int, float)) or b["max"] <= 0:
            raise GVIStructError("bound 'max' must be a positive number")
        per = b.get("per")
        if not (per == "action" or (isinstance(per, int) and per > 0)):
            raise GVIStructError("bound 'per' must be 'action' or positive integer seconds")

    _strict_keys(raw["authority"], _AUTHORITY_KEYS, "authority")
    auth = raw["authority"]
    if not isinstance(auth.get("policy"), str) or not isinstance(auth.get("signer"), str):
        raise GVIStructError("authority needs 'policy' and 'signer'")
    if "escalate" in auth:
        _strict_keys(auth["escalate"], _ESCALATE_KEYS, "authority.escalate")
        esc = auth["escalate"]
        if not isinstance(esc.get("to"), str):
            raise GVIStructError("authority.escalate needs 'to'")
        _check_predicate_shape(esc.get("when"), "authority.escalate.when")

    _strict_keys(raw["verify"], _VERIFY_KEYS, "verify")
    verify = raw["verify"]
    over = verify.get("over", {})
    _strict_keys(over, _OVER_KEYS, "verify.over")
    if not isinstance(over.get("name"), str) or not isinstance(over.get("fields"), list) or not over["fields"]:
        raise GVIStructError("verify.over needs 'name' and non-empty 'fields'")
    for f in over["fields"]:
        _check_field_entry(f, "verify.over.fields")
    assertions = verify.get("assertions")
    if not isinstance(assertions, list) or not assertions:
        raise GVIStructError("verify.assertions must be a non-empty array")
    for a in assertions:
        t = a.get("type")
        if t == "predicate":
            _strict_keys(a, {"type", "expr"}, "verify.assertion")
            _check_predicate_shape(a.get("expr"), "verify.assertion.expr")
        elif t == "delta":
            _strict_keys(a, {"type", "field", "op", "value"}, "verify.assertion")
            if not isinstance(a.get("field"), str) or a.get("op") not in _ALLOWED_PRED_OPS:
                raise GVIStructError("delta assertion needs 'field' and a valid 'op'")
            if "value" not in a:
                raise GVIStructError("delta assertion needs 'value'")
        elif t == "invariant":
            _strict_keys(a, {"type", "ref"}, "verify.assertion")
            if not isinstance(a.get("ref"), str):
                raise GVIStructError("invariant assertion needs 'ref'")
        else:
            raise GVIStructError(f"unknown assertion type '{t}'")

    rcpt = raw["receipt"]
    _strict_keys(rcpt, _RECEIPT_KEYS, "receipt")
    if rcpt.get("commits_to") != "trace-digest":
        raise GVIStructError("receipt.commits_to must be 'trace-digest'")
    if "narrative" in rcpt and rcpt["narrative"] != "advisory-only":
        raise GVIStructError("receipt.narrative must be 'advisory-only' when present")

    return Contract(raw=raw)
