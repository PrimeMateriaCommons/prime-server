<!-- s5-tensor: lambda=0.1765 irreducible=true transmission=local -->
# ADR-0174: Automated Test Harness, Benchmarking & Human-Readable Reporting

- **Status:** Accepted
- **Date:** 2026-12-18
- **Context:** `prime-server` has 124 tests across 15 suites (E0–E12) and an S5 pre-commit hook, but no CI workflow, no throughput/latency benchmarking harness, and no automated human-readable report.

## Decision

Adopt a three-part CI & reporting architecture modeled on `prime-kuramoto`:
1. **CI Workflow (`.github/workflows/ci.yml`):** Runs `python3 scripts/s5-markdown-hook.py` and `node scripts/ci-report.mjs` on push/PR, uploading `reports/ci-report.md` as a build artifact.
2. **Unified Harness (`scripts/ci-report.mjs`):** Executes `npm test`, captures pass/fail/suite counts and duration, and runs deterministic micro-benchmarks (canonicalization, Ed25519 sign/verify, `TokenBucketLimiter`) with p50/p95/ops-per-sec metrics.
3. **Human-Readable Report (`reports/ci-report.md`):** Generated Markdown summary with timestamp, git HEAD, test suite summary, and benchmark table.

## Consequences

- Every CI run and local `node scripts/ci-report.mjs` invocation produces an auditable, human-readable Markdown report.
- Benchmark regressions are visible without external SaaS dependencies.
