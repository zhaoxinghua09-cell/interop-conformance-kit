# Requirement levels per suite (C6) — 2026-12-13

> C6 asked for RFC 2119 levels and a place for "not automatable". This page assigns a level to
> each suite we run, names what is excluded from the automated denominator, and states that an
> untested MUST is a failure rather than a skip.

| Suite | Level | Why | Automatable |
|---|---|---|---|
| RFC 8785 JCS | MUST | canonical bytes are the base of every digest here | yes |
| W3C VC 2.0 syntax | MUST | a credential that does not parse is not a credential | yes (syntax only) |
| SCITT CDDL | MUST | envelope shape is the interoperability claim | yes |
| COSE sign1 vectors | MUST | algorithm/key-type binding is a rejection rule | yes |
| COSE EdDSA family | MUST | Ed25519/Ed448 parity is required by the profile | yes |
| Merkle receipts | MUST | inclusion/consistency are the receipt's meaning | yes |
| Log checkpoints | MUST | size‖root must be signed together | yes |
| Third-party interop | SHOULD | value comes from their vectors, not ours | yes |
| Receipt-v1 vectors | SHOULD | profile-level agreement, strict mode | yes |
| CBOR encoding | MUST | non-shortest forms are refused by design | yes |
| CLL receipt vectors | SHOULD | one log family among several | yes |
| Their verifier on ours | SHOULD | reverse direction; needs their package | yes, but package not vendored |
| Permit §2 fields | MAY | field mapping is informative here | yes |
| DID resolution | MUST | subject binding (P1) | yes |
| `cnf` holder key | MUST | holder binding (P2) | yes |
| Issuer chain | MUST | trust anchor path (P3) | yes |
| `parent_scope` narrowing | MUST | delegation attenuation (P4) | yes |
| Status tri-state | MUST | UNKNOWN must not pass (P5) | yes |

## Not automatable (excluded from the automated denominator, not from the report)

- whether a DID document is *authoritative* (only the caller's trust decision);
- whether a delegation's scope names mean the same thing to both parties;
- whether a receipt's off-log effect actually happened.

## Untested MUST

A MUST whose data is missing is reported BLOCKED, and BLOCKED is not a pass. It is also not a
skip: the suite row names why it could not run.
