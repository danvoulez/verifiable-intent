"""GVI-0 error taxonomy. Every rejection is fail-loud with a stable code.

Code families:
  GVI-STRUCT-*  structural/encoding violations (wire format)
  GVI-T1        closed-world scope resolution failure
  GVI-T2        naked / reachable irreversibility
  GVI-T3        missing aggregate bounds on repeatable effects
  GVI-T4        non-total or non-deterministic verification
  GVI-T5        receipt narrative quarantine violation
  GVI-AUTH-*    authority/signature violations (signer separation)
  GVI-EXEC-*    runtime violations (bounds, escalation, scope)
"""

from __future__ import annotations


class GVIError(Exception):
    """Base error. `code` is stable and machine-matchable; `detail` is for humans."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class GVIStructError(GVIError):
    def __init__(self, detail: str) -> None:
        super().__init__("GVI-STRUCT", detail)


class GVIScopeError(GVIError):
    def __init__(self, detail: str) -> None:
        super().__init__("GVI-T1", detail)


class GVIIrreversibleError(GVIError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail)  # GVI-T2a / GVI-T2b


class GVIBoundsError(GVIError):
    def __init__(self, detail: str) -> None:
        super().__init__("GVI-T3", detail)


class GVIVerifyError(GVIError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail)  # GVI-T4a / GVI-T4b


class GVIReceiptSpecError(GVIError):
    def __init__(self, detail: str) -> None:
        super().__init__("GVI-T5", detail)


class GVIAuthorityError(GVIError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail)  # GVI-AUTH-*


class GVIExecError(GVIError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail)  # GVI-EXEC-*
