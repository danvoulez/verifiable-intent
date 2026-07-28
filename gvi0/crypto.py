"""Ed25519 primitives. Kills the v0.1 flaw: no shared secrets anywhere.

A signer holds a SigningKey. Everyone else — operator, validator, auditor —
needs only the VerifyKey. Verification is public; signing is unforgeable
without the key. Key ids let the environment reason about reachability
without touching key material.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@dataclass(frozen=True)
class KeyPair:
    key_id: str
    _signing_key: SigningKey

    @property
    def verify_key(self) -> str:
        return _b64e(bytes(self._signing_key.verify_key))

    def sign(self, msg: bytes) -> str:
        return _b64e(bytes(self._signing_key.sign(msg).signature))


def generate(key_id: str) -> KeyPair:
    return KeyPair(key_id=key_id, _signing_key=SigningKey.generate())


def verify(verify_key_b64: str, msg: bytes, signature_b64: str) -> bool:
    try:
        VerifyKey(_b64d(verify_key_b64)).verify(msg, _b64d(signature_b64))
        return True
    except (BadSignatureError, ValueError):
        return False
