# ADR-0013: In-Toto DSSEv1 Pre-Authentication Cryptographic Verification and SLSA v1.0 Provenance Digest Binding

- **Status:** Accepted
- **Date:** 2026-12-31
- **Technical Domain:** CKS & Supply-Chain Security (SLSA v1.0 Build Provenance, In-Toto `Statement/v1`, `DSSEv1` PAE Cryptography) / AWS DOP-C02 (Artifact Integrity, Key Rotation, Protected Ref Confinement)

## Context

`internal/supplychain` (`ADR-0006`) verifies that container images are pinned by immutable `@sha256` digests and carry zero-shell `SPDX-2.x` SBOMs. However, SBOM inspection alone validates *package inventory*, not *build origin*:

1. **Unverified Laptop / Rogue Builder Push (`MITRE ATT&CK T1195.002`):** An attacker who compromises a developer workstation with registry push credentials can build a zero-shell Distroless image containing backdoored application bytecode and push a valid `@sha256` digest.
2. **Attestation Digest-Swap Attack:** Even when provenance signatures are checked, failing to bind the signed in-toto `subject[].digest.sha256` against the exact deployed OCI `@sha256` digest allows an attacker to attach a valid provenance envelope from benign `Image A` onto malicious `Image B`.

## Decision

1. **Implement Pure-Go `DSSEv1` Pre-Authentication Encoding (PAE) Multi-Key Verification (`internal/slsa/dsse.go`):**
   - Encodes `"DSSEv1 <len(type)> <type> <len(body)> <body>"` before hashing/verifying so attacker-controlled boundaries cannot collide across `payloadType` and `payload`.
   - Authenticates envelopes against concatenated PKIX PEM trust bundles supporting both **ECDSA (`P-256` / `P-384`)** and **Ed25519** keys indexed by 128-bit SPKI SHA-256 `keyid` fingerprints for zero-downtime key rotation, using zero external dependencies.

2. **Enforce SLSA v1.0 Provenance Origin & OCI Digest Binding (`internal/slsa/provenance.go`, `cmd/slsa-provenance-guard`):**
   - `VerifyImageProvenance` requires constant-time (`hmac.Equal`) equality between the deployed OCI `@sha256` digest and `subject[].digest.sha256`.
   - Enforces hermetic CI `runDetails.builder.id` prefixes (rejecting local Docker builds), canonical `externalParameters.workflow.repository`, protected release refs (`refs/heads/main`, `refs/tags/v*`), `.github/workflows/` path confinement, and a pinned 40-char Git commit SHA in `resolvedDependencies`.

## Consequences

- **End-to-End Artifact Origin Proof:** Workloads must now satisfy *who* built the binary (`SLSA v1.0` CI runner + protected Git commit/ref) in addition to *what* packages reside inside (`SPDX-2.3` zero-shell SBOM) and *how* it executes (`CEL` + `PSA restricted`).
- **Zero Transitive Crypto CVEs:** All DSSE PAE, ECDSA, and Ed25519 verification executes inside Go 1.26 standard library `crypto/*` under `os.DirFS` file confinement.
