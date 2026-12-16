# TrustAnchorProof — Repo 18

Offline Python standard-library trust-anchor verifier. It verifies local trust-anchor registries, certificate-chain-style hierarchy, trusted timestamp tokens, synthetic CRL/OCSP revocation evidence, anchor rotation lineage/pinning, cross-checkpoint consistency and evidence continuity. It never creates execution capabilities or authorizes a release.

## Trust model

Anchor registry records contain anchor_id, issuer, fingerprint, purpose, scope, valid_from, expires_at, status, role, parent_id, key identifier, algorithm and parent-signed evidence. Hierarchy is root -> intermediate -> issuer. Every path must terminate at a pinned root. Root, intermediate and issuer signatures in fixtures use deterministic HMAC-SHA256 test authenticators only. These are public synthetic test fixtures, not production identities, certificates, private keys or cryptographic trust anchors.

## Verifiers

- Registry/chain: strict schema, unique IDs/fingerprints, subject fingerprint, parent signature, role hierarchy, cycle/broken-chain detection, purpose/scope, validity, status and pinned-root enforcement.
- Timestamp: TSA issuer and fingerprint, exact evidence digest binding, signature, issued/expiry interval, freshness, maximum clock skew and nonce replay.
- Revocation: CRL-style and OCSP-style records, signed by a scoped revocation authority; target ID/fingerprint binding, freshness and replay checks. REVOKED, SUSPENDED, EXPIRED or unknown status fails closed.
- Rotation: old/new fingerprint and identity continuity, same authority/purpose/scope/parent, old-anchor signature, pinned old fingerprint and validity window. Unexpected substitution is rejected.
- Consistency: ordered checkpoint sequences and parent-head linkage; conflicting roots at the same tree/sequence, gaps and split-view/fork evidence fail closed.
- Continuity: trust decision records bind exact SHA-256 digests of BoundaryProof, AuthorityProof, PolicyProof and ExecutionProof live evidence.
- Audit: redacted, local, append-only hash-chained records with duplicate-event and tamper checks.

## Live result

BLOCK is expected and intentional. No production-authenticated trust-anchor registry, production TSA, or externally authenticated CRL/OCSP evidence is configured. Synthetic test fixtures are not promoted into live trust. The current live decision is read-only and all execution/release flags remain false.

## Upstream integration

The integration verifies the existing MANIFEST.sha256 entries for all 18 repositories: 12 source Proof repositories plus RoundTable, PluginProof, PolicyProof, AuthorityProof, ExecutionProof and BoundaryProof. It does not rewrite or repair upstream files. It captures the four upstream evidence-file digests for continuity.

## CLI

    python3 -m trustanchorproof verify-sources
    python3 -m trustanchorproof evaluate-live
    python3 -m trustanchorproof verify-audit

verify-sources returns exit 2 on any invalid/missing upstream manifest. evaluate-live returns exit 2 for BLOCK. Commands are offline and read-only against upstream repositories.

## Production readiness limitations

No production trust is claimed. A real deployment still requires authenticated asymmetric signatures and secure key custody, independently provisioned/pinned roots, verified intermediate issuance, a real TSA token format and trusted TSA identity, authenticated CRL/OCSP responders and freshness, operational rotation governance, external split-view witnesses, and externally anchored audit. HMAC fixtures do not provide production authenticity. This package verifies evidence; it does not issue certificates or enforce runtime trust.
