"""Authority: the signer is in the grammar, not beside it (§3.1).

v0.2 hardening:
  - Ed25519 throughout. The signer's private key is only ever needed inside
    `authorize`/`ratify`; everyone else verifies with public keys. There is no
    shared secret for the Operator to steal.
  - Receipt ratification: a receipt is a deterministic fold ANYONE can compute,
    which means anyone can forge a plausible-looking one. Ratification closes
    that: the signer independently re-derives the receipt from the trace,
    compares, and signs the trace digest. A receipt without valid ratification
    is a draft, not an artifact of record.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable

from .contract import Contract, Environment, find_shared_principal_key
from .crypto import KeyPair, verify
from .errors import GVIAuthorityError
from .trace import Trace, canonical, derive_receipt
from .typecheck import typecheck


@dataclass(frozen=True)
class SignedContract:
    contract: Contract
    signer: str
    policy: str
    signature: str  # Ed25519 over canonical(contract), base64

    def verify_signature(self, env: Environment) -> bool:
        principal = env.principals.get(self.signer)
        if principal is None:
            return False
        return verify(principal.verify_key, canonical(self.contract.raw), self.signature)


def _require_separate_reachable_signer(c: Contract, env: Environment) -> None:
    signer = c.authority["signer"]
    if signer == env.operator or signer == c.actor:
        raise GVIAuthorityError(
            "GVI-AUTH-1",
            f"signer '{signer}' is not a separate principal from operator '{env.operator}'; "
            f"self-attribution is not authorization",
        )
    principal = env.principals.get(signer)
    if principal is None:
        raise GVIAuthorityError("GVI-AUTH-2", f"no public key registered for signer '{signer}'")
    if principal.key_id in env.operator_reachable_key_ids:
        raise GVIAuthorityError(
            "GVI-AUTH-3",
            f"signer key '{principal.key_id}' is addressable by operator '{env.operator}'; "
            f"'cannot alter without signing' reduces to key reachability, and here it collapses",
        )
    shared = find_shared_principal_key(env)
    if shared is not None:
        raise GVIAuthorityError(
            "GVI-AUTH-10",
            f"principals '{shared[0]}' and '{shared[1]}' share public-key material; "
            f"authority over a topology of aliased roles is self-authorization",
        )


def authorize(c: Contract, env: Environment, signer_key: KeyPair) -> SignedContract:
    """The signer independently re-validates before signing. If it doesn't
    typecheck, there is no signature — not an error after the fact."""
    _require_separate_reachable_signer(c, env)
    signer = c.authority["signer"]
    if signer_key.key_id != env.principals[signer].key_id:
        raise GVIAuthorityError(
            "GVI-AUTH-4",
            f"presented key '{signer_key.key_id}' does not match registered key for '{signer}'",
        )
    typecheck(c, env)
    return SignedContract(contract=c, signer=signer, policy=c.authority["policy"],
                          signature=signer_key.sign(canonical(c.raw)))


def ratify_receipt(
    signed: SignedContract,
    trace: Trace,
    invariants: dict[str, Callable[[list[dict[str, Any]]], bool]],
    signer_key: KeyPair,
    env: Environment,
    executor: str,
) -> dict[str, Any]:
    """Signer-side ratification (§3.3 closure, v0.7 hardened). Before signing
    anything, the ratifier independently verifies:
      - the genesis event binds THIS executor id and key (C2)
      - chain + per-event attestations against that registered key
      - every observation is signed by a REGISTERED observer, distinct from
        the executor (C3)
      - ratifier and executor are not the same key (separation)
    Only then does it re-derive the receipt and sign its claims."""
    executor_principal = env.principals.get(executor)
    if executor_principal is None:
        raise GVIAuthorityError("GVI-AUTH-7", f"no public key registered for executor '{executor}'")
    genesis = trace.events[0] if trace.events else None
    if (genesis is None or genesis.kind != "run-started"
            or genesis.payload.get("executor") != executor
            or genesis.payload.get("executor_key_id") != executor_principal.key_id):
        raise GVIAuthorityError(
            "GVI-AUTH-8",
            "trace genesis does not bind the claimed executor identity; refusing to ratify "
            "a run whose authorship is hearsay",
        )
    # AUTH-11 (audit C1): the trace must be born from THIS exact signed
    # contract — name, nonce, digest, signer. A permissive run's evidence can
    # no longer be ratified as a restrictive contract's receipt.
    contract_digest = hashlib.sha256(canonical(signed.contract.raw)).hexdigest()
    if (genesis.payload.get("contract") != signed.contract.name
            or genesis.payload.get("nonce") != signed.contract.nonce
            or genesis.payload.get("contract_digest") != contract_digest
            or genesis.payload.get("signer") != signed.signer):
        raise GVIAuthorityError(
            "GVI-AUTH-11",
            "trace genesis does not bind this exact signed contract (name, nonce, "
            "digest, signer); a trace born elsewhere is structurally ineligible "
            "for ratification here",
        )
    effect_ids = {e["id"] for e in signed.contract.effects}
    if not trace.verify_chain(executor_principal.verify_key):
        raise GVIAuthorityError("GVI-AUTH-5", "trace failed chain verification; nothing to ratify")
    signer_principal = env.principals.get(signed.signer)
    if signer_principal is None:
        raise GVIAuthorityError("GVI-AUTH-2", f"no public key registered for signer '{signed.signer}'")
    if signer_key.key_id != signer_principal.key_id:
        raise GVIAuthorityError("GVI-AUTH-4", "ratifier key does not match the registered signer key")
    if signer_principal.verify_key == executor_principal.verify_key:
        raise GVIAuthorityError(
            "GVI-AUTH-10",
            "ratifier and executor share key material; self-ratification is not "
            "ratification, whatever the labels say",
        )
    shared = find_shared_principal_key(env)
    if shared is not None:
        raise GVIAuthorityError(
            "GVI-AUTH-10",
            f"principals '{shared[0]}' and '{shared[1]}' share public-key material; "
            f"refusing to ratify inside a topology of aliased roles",
        )
    for ev in trace.events:
        if ev.kind == "output" and "observed_by" in ev.payload:
            observer = env.principals.get(ev.payload["observed_by"])
            if observer is None:
                raise GVIAuthorityError(
                    "GVI-AUTH-9",
                    f"observer '{ev.payload['observed_by']}' is not registered; unauthenticated "
                    f"observation cannot ground a ratified receipt",
                )
            if observer.verify_key == executor_principal.verify_key:
                raise GVIAuthorityError(
                    "GVI-AUTH-10",
                    "observer and executor share key material; independence claimed "
                    "is independence refused",
                )
            if (ev.payload.get("contract_digest") != contract_digest
                    or ev.payload.get("nonce") != signed.contract.nonce):
                raise GVIAuthorityError(
                    "GVI-AUTH-11",
                    "observation binds a different contract or run; evidence does not "
                    "travel between signed contracts",
                )
            if ev.payload.get("effect_id") not in effect_ids:
                raise GVIAuthorityError(
                    "GVI-AUTH-11",
                    f"observation covers effect '{ev.payload.get('effect_id')}', which "
                    f"this contract does not declare",
                )
            claims = {k: v for k, v in ev.payload.items() if k != "observation_sig"}
            if not verify(observer.verify_key, canonical(claims), ev.payload["observation_sig"]):
                raise GVIAuthorityError(
                    "GVI-AUTH-9",
                    "observation signature invalid; the observation does not prove itself",
                )
    # AUTH-12 (audit C4): terminal closure + observation-set equality. The
    # last event must be run-sealed, and per effect the signed observed
    # intent set must equal the applied intent set in the sealed prefix —
    # a stale observation cannot ratify later effects.
    last = trace.events[-1] if trace.events else None
    if last is None or last.kind != "run-sealed":
        raise GVIAuthorityError(
            "GVI-AUTH-12",
            "run is not sealed; ratification requires terminal closure — an open "
            "trace can still grow past its observations",
        )
    for e in signed.contract.effects:
        applied = sorted(
            ev.payload["intent_digest"] for ev in trace.events
            if ev.kind == "effect-applied" and ev.payload.get("effect_id") == e["id"]
        )
        if not applied:
            continue
        observed: Any = None
        for ev in trace.events:
            if ev.kind == "output" and "observed_by" in ev.payload \
                    and ev.payload.get("effect_id") == e["id"]:
                observed = ev.payload.get("intent_digests")
        if observed is None or sorted(observed) != applied:
            raise GVIAuthorityError(
                "GVI-AUTH-12",
                f"effect '{e['id']}': the signed observation set does not equal the "
                f"applied intent set at the sealed trace digest; a stale observation "
                f"cannot ratify later effects",
            )
    if not signed.verify_signature(env):
        raise GVIAuthorityError("GVI-AUTH-6", "contract signature invalid; refusing to ratify")
    receipt = derive_receipt(signed.contract, trace, invariants)
    # Ratification binds the CLAIMS, not just the trace: altering status,
    # counts, or effects after ratification breaks public verification.
    claims = {k: v for k, v in receipt.items() if k != "ratified"}
    claims_digest = hashlib.sha256(canonical(claims)).hexdigest()
    return {
        **receipt,
        "ratified": True,
        "ratified_by": signed.signer,
        "ratification": signer_key.sign(bytes.fromhex(claims_digest)),
    }


def verify_ratification(receipt: dict[str, Any], env: Environment) -> bool:
    """Public verification: the ratification must commit to the receipt's own
    claims (status, counts, effects, trace digest) — a truthful trace with a
    lying summary no longer verifies."""
    if not receipt.get("ratified"):
        return False
    principal = env.principals.get(receipt["ratified_by"])
    if principal is None:
        return False
    claims = {k: v for k, v in receipt.items()
              if k not in ("ratified", "ratified_by", "ratification")}
    claims_digest = hashlib.sha256(canonical(claims)).hexdigest()
    return verify(principal.verify_key, bytes.fromhex(claims_digest),
                  receipt["ratification"])
