"""GVI-0: Grammar of Verifiable Intent — reference implementation, v0.2.

Pipeline: parse -> typecheck (T1-T5) -> authorize (§3.1, Ed25519)
        -> execute (journaled, attested) -> receipt (§3.3, ratified)
"""

from .authority import SignedContract, authorize, ratify_receipt, verify_ratification
from .contract import Contract, Environment, PrincipalKey, parse_contract
from .crypto import KeyPair, generate, verify
from .effects import EffectAdapter, SimulatedLedger
from .errors import GVIError
from .executor import Approval, Executor, Intent
from .lifecycle import State, derive_state
from .registry import (CapabilityGrant, CapabilityRegistry, GrantRegistry,
                       StaticCapabilityRegistry, grant_capability)
from .surface import compile_surface, parse_surface
from .trace import Trace, derive_receipt
from .typecheck import typecheck

__all__ = [
    "Approval",
    "CapabilityGrant",
    "CapabilityRegistry",
    "Contract",
    "EffectAdapter",
    "Environment",
    "Executor",
    "GVIError",
    "GrantRegistry",
    "Intent",
    "KeyPair",
    "PrincipalKey",
    "SignedContract",
    "SimulatedLedger",
    "State",
    "StaticCapabilityRegistry",
    "Trace",
    "authorize",
    "compile_surface",
    "derive_receipt",
    "derive_state",
    "generate",
    "grant_capability",
    "parse_contract",
    "parse_surface",
    "ratify_receipt",
    "typecheck",
    "verify",
    "verify_ratification",
]

__version__ = "0.9.0"
