# The Ξ-Constitution — Sovereign Contract Architecture

**Version:** 0.1.0-pre-release  
**DAG Root:** `sha256:f416cf166ca42e94fa69aa0d793a05572a19381277e4223e42a635ff864d6c83`  
**Current-Chain Verdict:** `NOT_EVALUATED`

## Foundational Invariants
1. **Local-First & Zero Remote Endpoints:** Default signing (`ML-DSA-87`, NIST FIPS 204) and verification operate offline.
2. **Fail-Closed Operation:** Missing keys, invalid signatures, non-contractive tensors (`||G||_1 >= 1`), or unstable Q-SQD bounds (`SILENCE_QUANTUM_NOISE`) halt execution.
3. **Verdict Discipline:** `NOT_EVALUATED` is preserved until a Phase 7 package is supplied and externally evaluated.

## Active Contract Structure (`contracts/*.av`)

| Contract ID | Phase | Description |
|---|---|---|
| `S0-baseline-pipeline-audit` | S0 | S0 is a contract, not a plan. It says: this repo has a pipeline; the pipeline's jobs are checks; every check has a cone-instance, a path, an assertion, and a status; the S0 contract renders to the files that measure this. |
| `attestation` | S2 | Signed attestation chain: rendering attestation (typewriter receipts) and build attestation (SLSA provenance with verification instances). |
| `branch-protection` | S1 | Branch protection rules: required checks, signed commits, linear history, reviews. |
| `commit-signing` | S1 | Signed commits required on main: GPG/SSH signing, verification in CI. |
| `dependency-pinning` | S1 | Every external dependency pinned; pin change requires lockfile diff. |
| `governance` | S9 | Governance agenda and maintenance cadence: procedure specs, cadence workflow, verdict-transition checklist. |
| `merkle-attestation` | S4 | Whole-repository Merkle attestation: tree hash, tree attestation, CI job. |
| `prime-attribution` | S5 | Prime attribution and cone check: tensor headers, telemetry, folder aggregate, cone-check CI. |
| `reproducible-builds` | S3 | Reproducible builds: deterministic output, rebuild verification, non-reproducibility register. |
| `residual-register` | S7 | Residual register consolidation and CI-state mapping. |
| `restructure` | S6 | Restructure and differential preservation: target pipeline, migration script, differential test. |
| `sbom` | S1 | SPDX or CycloneDX SBOM produced per release. |
| `scorecard` | S1 | Scorecard runs; score diffed per release. |
| `sealed-state` | S8 | Sealed state and preserved verdict: sealed-state attestation, sealed-joints inventory, release-seal script. |
