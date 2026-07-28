# Security Policy

GVI-0 is, by design, security-critical code: its entire purpose is to make
unauthorized or unverifiable action ungrammatical. Vulnerabilities here are
not ordinary bugs — they are breaks in the trust chain.

## Reporting

Please use **GitHub Private Vulnerability Reporting** on this repository
(Security → Report a vulnerability). Do not open public issues for
vulnerabilities. Expect acknowledgment within 72 hours.

Especially valuable reports — the classes of break this project exists to
prevent:

- A way to execute against a mutated or unsigned contract
- A way to forge, alter, or travel an approval, observation, grant,
  ratification, or receipt
- A way to make a receipt claim something the trace does not prove
- A replay of any single-use artifact (contract run, approval, intent)
- A gap between the published JSON Schema and the runtime parser

Adversarial proofs-of-concept are welcome and, historically here, get fixed
with named regression tests crediting the finding.

## Scope and honesty boundaries

- **In scope:** the `gvi0` package, the surface parser, the wire format,
  and the trust invariants documented in `README.md`.
- **Reference-only:** `SimulatedLedger` is a deterministic test adapter, not
  a production integration. HMAC/key custody in real deployments, observer
  independence in production topologies, and side-channel resistance of the
  host are deployment responsibilities documented in the README.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.7.x   | yes       |
| < 0.7   | no — upgrade; earlier versions predate the audit hardening |
