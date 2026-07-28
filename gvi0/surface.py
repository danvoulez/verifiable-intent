"""GVI-0 surface language: the textual grammar from the original draft,
compiled to the JSON wire format.

Design rules:
  - the parser EMITS wire JSON; it invents no semantics of its own
  - everything the wire format requires, the surface must say (nonce,
    repeatable, signer) — silence is not a default
  - errors fail loud with a line number and a stable code (GVI-SURFACE)
"""

from __future__ import annotations

import re
from typing import Any

from .errors import GVIError

_DURATION = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_OPS = ("not-in", "==", "!=", "<=", ">=", "<", ">", "in")
_SECTION = {"contract", "scope", "effect", "bounds", "authority", "verify", "receipt"}

_TOKEN_RE = re.compile(r'"[^"]*"|\[|\]|\(|\)|,|==|!=|<=|>=|not-in|[^\s\[\](),]+')


class _SurfaceError(GVIError):
    def __init__(self, line_no: int, detail: str) -> None:
        super().__init__("GVI-SURFACE", f"line {line_no}: {detail}")


def _tokenize(text: str, line_no: int) -> list[str]:
    tokens = _TOKEN_RE.findall(text)
    if not tokens:
        raise _SurfaceError(line_no, "empty statement")
    return tokens


def _parse_duration(tok: str, line_no: int) -> int:
    m = re.fullmatch(r"(\d+)([smhd]?)", tok)
    if not m:
        raise _SurfaceError(line_no, f"bad duration '{tok}' (want e.g. 300, 30m, 4h, 7d)")
    return int(m.group(1)) * _DURATION[m.group(2) or "s"]


def _parse_literal(tok: str, line_no: int) -> Any:
    if tok.startswith('"') and tok.endswith('"'):
        return tok[1:-1]
    if tok == "true":
        return True
    if tok == "false":
        return False
    try:
        return int(tok)
    except ValueError:
        pass
    try:
        return float(tok)
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9_./-]+", tok):
        return tok
    raise _SurfaceError(line_no, f"unparseable literal '{tok}'")


class _PredParser:
    """Recursive descent: or < and < not < atom. Emits wire predicates."""

    def __init__(self, tokens: list[str], line_no: int) -> None:
        self._toks = tokens
        self._pos = 0
        self._line = line_no

    def _peek(self) -> str | None:
        return self._toks[self._pos] if self._pos < len(self._toks) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise _SurfaceError(self._line, "unexpected end of predicate")
        self._pos += 1
        return tok

    def parse(self) -> dict[str, Any]:
        out = self._or()
        if self._peek() is not None:
            raise _SurfaceError(self._line, f"trailing token '{self._peek()}' in predicate")
        return out

    def _or(self) -> dict[str, Any]:
        parts = [self._and()]
        while self._peek() == "or":
            self._next()
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else {"or": parts}

    def _and(self) -> dict[str, Any]:
        parts = [self._not()]
        while self._peek() == "and":
            self._next()
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else {"and": parts}

    def _not(self) -> dict[str, Any]:
        if self._peek() == "not":
            self._next()
            return {"not": self._not()}
        return self._atom()

    def _atom(self) -> dict[str, Any]:
        if self._peek() == "(":
            self._next()
            inner = self._or()
            if self._next() != ")":
                raise _SurfaceError(self._line, "unclosed '(' in predicate")
            return inner
        field = self._next()
        op = self._next()
        if op not in _OPS:
            raise _SurfaceError(self._line, f"expected comparison op after '{field}', got '{op}'")
        value = self._value()
        return {"field": field, "op": op, "value": value}

    def _value(self) -> Any:
        if self._peek() == "[":
            self._next()
            items = []
            while True:
                items.append(_parse_literal(self._next(), self._line))
                tok = self._next()
                if tok == "]":
                    break
                if tok != ",":
                    raise _SurfaceError(self._line, f"expected ',' or ']' in list, got '{tok}'")
            return items
        return _parse_literal(self._next(), self._line)


def _parse_predicate(text: str, line_no: int) -> dict[str, Any]:
    return _PredParser(_tokenize(text, line_no), line_no).parse()


def compile_surface(text: str) -> dict[str, Any]:
    """Surface text -> wire dict. Pure syntax; typing happens downstream."""
    wire: dict[str, Any] = {}
    section: str | None = None
    current_effect: dict[str, Any] | None = None

    lines: list[tuple[int, str]] = []
    for no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.split("#", 1)[0].strip()
        if stripped:
            lines.append((no, stripped))
    if not lines:
        raise _SurfaceError(0, "empty contract")

    for no, line in lines:
        head = line.split(None, 1)[0]
        rest = line[len(head):].strip()

        if head == "contract":
            if not rest:
                raise _SurfaceError(no, "contract needs a name")
            wire["contract"] = rest
            section = "contract"
            continue
        if "contract" not in wire:
            raise _SurfaceError(no, "contract must start with 'contract <name>'")

        if head == "scope":
            wire["scope"] = {"closures": []}
            section = "scope"
            continue
        if head == "effect":
            if not rest:
                raise _SurfaceError(no, "effect needs an id")
            current_effect = {"id": rest, "repeatable": None}
            wire.setdefault("effects", []).append(current_effect)
            section = "effect"
            continue
        if head == "bounds":
            wire["bounds"] = []
            section = "bounds"
            continue
        if head == "authority":
            wire["authority"] = {}
            section = "authority"
            continue
        if head == "verify":
            wire["verify"] = {"assertions": []}
            section = "verify"
            continue
        if head == "receipt":
            wire["receipt"] = {}
            section = "receipt"
            continue

        if section == "contract":
            if head == "actor":
                wire["actor"] = rest
            elif head == "issued":
                wire["issued"] = rest
            elif head == "ttl":
                wire["ttl_seconds"] = _parse_duration(rest, no)
            elif head == "nonce":
                wire["nonce"] = rest
            else:
                raise _SurfaceError(no, f"unknown header field '{head}'")

        elif section == "scope":
            if head != "closure":
                raise _SurfaceError(no, f"scope expects 'closure <ref> fields ...', got '{head}'")
            m = re.fullmatch(r"(\S+)\s+fields\s+(.+)", rest)
            if not m:
                raise _SurfaceError(no, "closure syntax: closure <ref> fields f1, f2, ...")
            fields = [f.strip() for f in m.group(2).split(",") if f.strip()]
            if not fields:
                raise _SurfaceError(no, "closure needs at least one field")
            wire["scope"]["closures"].append({"ref": m.group(1), "fields": fields})

        elif section == "effect":
            assert current_effect is not None
            if head == "on":
                m = re.fullmatch(r"(\S+?)\.(\S+?)(?:\s+where\s+(.+))?", rest)
                if not m:
                    raise _SurfaceError(no, "on syntax: on <closure>.<path> [where <predicate>]")
                target: dict[str, Any] = {"closure": m.group(1), "path": m.group(2)}
                if m.group(3):
                    target["where"] = _parse_predicate(m.group(3), no)
                current_effect["on"] = target
            elif head == "class":
                if rest == "reversible":
                    current_effect["class"] = "reversible"
                elif rest == "irreversible":
                    current_effect["class"] = "irreversible"
                elif rest.startswith("compensatable by "):
                    current_effect["class"] = "compensatable"
                    current_effect["compensated_by"] = rest[len("compensatable by "):]
                elif rest.startswith("irreversible boundary "):
                    current_effect["class"] = "irreversible"
                    current_effect["prevention_boundary"] = rest[len("irreversible boundary "):]
                else:
                    raise _SurfaceError(
                        no, "class syntax: reversible | compensatable by <action> | "
                            "irreversible boundary <capability>")
            elif head == "repeatable":
                if rest not in ("true", "false"):
                    raise _SurfaceError(no, "repeatable must be 'true' or 'false' (explicit, no default)")
                current_effect["repeatable"] = rest == "true"
            elif head == "limit":
                m = re.fullmatch(r"(\S+)\s+max\s+(\d+(?:\.\d+)?)\s+(\S+)", rest)
                if not m:
                    raise _SurfaceError(no, "limit syntax: limit <field> max <N> <unit>")
                qty = float(m.group(2))
                current_effect["limit"] = {
                    "field": m.group(1),
                    "max": int(qty) if qty == int(qty) else qty,
                    "unit": m.group(3),
                }
            else:
                raise _SurfaceError(no, f"unknown effect field '{head}'")

        elif section == "bounds":
            m = re.fullmatch(
                r"(count|sum|distinct)(?:\((\S+)\))?\s+max\s+(\d+(?:\.\d+)?)\s*(?:\S+\s+)?per\s+(\S+)",
                line)
            if not m:
                raise _SurfaceError(
                    no, "bound syntax: count|sum(f)|distinct(f) max N [unit] per <action|duration>")
            bound: dict[str, Any] = {"metric": m.group(1), "max": float(m.group(3))}
            if m.group(2):
                bound["field"] = m.group(2)
            per = m.group(4)
            bound["per"] = "action" if per == "action" else _parse_duration(per, no)
            if bound["max"] == int(bound["max"]):
                bound["max"] = int(bound["max"])
            wire["bounds"].append(bound)

        elif section == "authority":
            if head == "policy":
                wire["authority"]["policy"] = rest
            elif head == "signer":
                wire["authority"]["signer"] = rest
            elif head == "escalate":
                m = re.fullmatch(r"on\s+(.+?)\s+to\s+(\S+)", rest)
                if not m:
                    raise _SurfaceError(no, "escalate syntax: escalate on <predicate> to <principal>")
                wire["authority"]["escalate"] = {
                    "when": _parse_predicate(m.group(1), no),
                    "to": m.group(2),
                }
            else:
                raise _SurfaceError(no, f"unknown authority field '{head}'")

        elif section == "verify":
            if head == "over":
                m = re.fullmatch(r"(\S+)\s+fields\s+(.+)", rest)
                if not m:
                    raise _SurfaceError(no, "over syntax: over <name> fields f1:type, f2:type, ...")
                raw_fields = [f.strip() for f in m.group(2).split(",") if f.strip()]
                if not raw_fields:
                    raise _SurfaceError(no, "over needs at least one field")
                fields: list[Any] = []
                for rf in raw_fields:
                    if ":" in rf:
                        name, _, ftype = rf.partition(":")
                        fields.append({"name": name.strip(), "type": ftype.strip()})
                    else:
                        raise _SurfaceError(
                            no, f"field '{rf}' has no type; verification must be total (T4). "
                                f"Use name:type, e.g. mismatches:number")
                wire["verify"]["over"] = {"name": m.group(1), "fields": fields}
            elif head == "invariant":
                wire["verify"]["assertions"].append({"type": "invariant", "ref": rest})
            elif head == "delta":
                pred = _parse_predicate(rest, no)
                if set(pred.keys()) != {"field", "op", "value"}:
                    raise _SurfaceError(no, "delta takes a simple comparison: delta <field> <op> <value>")
                wire["verify"]["assertions"].append(
                    {"type": "delta", "field": pred["field"], "op": pred["op"], "value": pred["value"]})
            elif head == "predicate":
                wire["verify"]["assertions"].append(
                    {"type": "predicate", "expr": _parse_predicate(rest, no)})
            else:
                raise _SurfaceError(no, f"unknown verify field '{head}'")

        elif section == "receipt":
            if head == "commits-to":
                if rest != "trace-digest":
                    raise _SurfaceError(no, "receipt commits only to 'trace-digest'")
                wire["receipt"]["commits_to"] = "trace-digest"
            elif head == "narrative":
                if rest != "advisory-only":
                    raise _SurfaceError(no, "narrative is 'advisory-only' or absent (T5)")
                wire["receipt"]["narrative"] = "advisory-only"
            else:
                raise _SurfaceError(no, f"unknown receipt field '{head}'")
        else:
            raise _SurfaceError(no, f"statement outside any section: '{line}'")

    for e in wire.get("effects", []):
        if e.get("repeatable") is None:
            raise _SurfaceError(0, f"effect '{e['id']}' did not declare 'repeatable' "
                                   f"(explicit, no default)")
    return wire


def parse_surface(text: str, env: Any = None) -> Any:
    """Surface text -> typed Contract (when env given) or structural Contract."""
    from .contract import parse_contract
    from .typecheck import typecheck

    contract = parse_contract(compile_surface(text))
    return typecheck(contract, env) if env is not None else contract
