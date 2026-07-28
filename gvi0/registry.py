"""Dynamic capability registry — T2 as a living property, not a snapshot.

v0.3 checked prevention boundaries at typecheck time against a frozen set.
That answer decays: the Operator can GAIN a capability after signing
(privilege escalation, a bad deploy, a compromised host), and the contract
would still look safe on paper while the topology already collapsed.

Here the capability world is:
  - consulted at the execution boundary AND per intent, at intent time
  - made of signed, expiring grants — a capability is a verifiable artifact
    issued by an authority, never a mutable flag someone forgot to clear
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .contract import Environment
from .crypto import KeyPair, verify
from .errors import GVIError
from .trace import canonical


@dataclass(frozen=True)
class CapabilityGrant:
    """A signed, expiring statement that `principal` holds `capability`.
    Verified against the issuer's registered public key."""
    principal: str
    capability: str
    issuer: str
    issued_at: float
    expires_at: float
    signature: str

    def body(self) -> dict[str, Any]:
        return {
            "principal": self.principal,
            "capability": self.capability,
            "issuer": self.issuer,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


def grant_capability(principal: str, capability: str, issuer: str,
                     key: KeyPair, issued_at: float, ttl_seconds: float) -> CapabilityGrant:
    body = {
        "principal": principal,
        "capability": capability,
        "issuer": issuer,
        "issued_at": issued_at,
        "expires_at": issued_at + ttl_seconds,
    }
    return CapabilityGrant(**body, signature=key.sign(canonical(body)))


class CapabilityRegistry(Protocol):
    def holds(self, principal: str, capability: str, at: float) -> bool:
        """Does `principal` hold `capability` at time `at`? Consulted live."""


class StaticCapabilityRegistry:
    """Backwards-compatible adapter over a fixed mapping."""

    def __init__(self, holdings: dict[str, frozenset[str]]) -> None:
        self._holdings = holdings

    def holds(self, principal: str, capability: str, at: float) -> bool:
        return capability in self._holdings.get(principal, frozenset())


class GrantRegistry:
    """Live registry of signed grants. Forged grants fail loud on admission;
    expired grants simply stop answering True. Revocation is explicit."""

    def __init__(self, env: Environment) -> None:
        self._env = env
        self._grants: list[CapabilityGrant] = []
        self._revoked: set[tuple[str, str]] = set()  # (principal, capability)

    def admit(self, grant: CapabilityGrant) -> None:
        issuer = self._env.principals.get(grant.issuer)
        if issuer is None or not verify(issuer.verify_key, canonical(grant.body()),
                                        grant.signature):
            raise GVIError(
                "GVI-CAP-1",
                f"capability grant for '{grant.principal}:{grant.capability}' failed "
                f"verification against issuer '{grant.issuer}'; a capability the world "
                f"cannot verify is not a capability",
            )
        self._grants.append(grant)

    def revoke(self, principal: str, capability: str) -> None:
        self._revoked.add((principal, capability))

    def holds(self, principal: str, capability: str, at: float) -> bool:
        if (principal, capability) in self._revoked:
            return False
        return any(
            g.principal == principal
            and g.capability == capability
            and g.issued_at <= at < g.expires_at
            for g in self._grants
        )
