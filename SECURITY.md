# TrustAnchorProof security boundary

- Python standard library only; no network clients, installers, subprocess execution, dynamic eval/exec, phone bridge, or release/execution interface.
- Upstream integration reads manifests and JSON evidence only. No upstream repository is modified.
- Registry profile is explicitly SYNTHETIC_TEST_ONLY_NO_PRODUCTION_TRUST. HMAC keys are deterministic public fixture material. No production identity/authenticity claim.
- Root self-signature and parent signatures validate only synthetic fixtures; they are not PKI certificate validation or real asymmetric signatures.
- Pinned fingerprints are compared exactly. Chain hierarchy and authority purpose/scope are checked at every level.
- Timestamp tokens bind the exact evidence SHA-256, TSA identity/fingerprint, issue/expiry, clock skew, freshness and nonce.
- CRL/OCSP-style evidence binds exact target ID/fingerprint and issuer role. REVOKED/SUSPENDED/EXPIRED/unknown fails closed.
- Rotation requires old-anchor signature, old pin, unchanged issuer identity/role/purpose/scope/parent and active validity window.
- Consistency records detect same-sequence conflicting roots, sequence gaps and parent-chain discontinuity.
- Continuity binds the exact BoundaryProof, AuthorityProof, PolicyProof and ExecutionProof evidence file digests.
- Audit is redacted and hash-chained locally; it is not externally anchored or tamper-proof against a privileged filesystem attacker.
- No execution capability is created; execution, release authorization and release execution are always false.
