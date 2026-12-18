<!-- s5-tensor: lambda=0.0667 irreducible=true transmission=local -->
# PLAN-0174: Test Harness, Benchmarking & Human-Readable Reporting

1. **Create `scripts/ci-report.mjs`:**
   - Run `npm test` and parse test/suite/pass/fail/duration counts.
   - Run 1,000-iteration micro-benchmarks for:
     - `canonicalObject` serialization
     - `signMailboxContract` / `verifyMailboxContract` (Ed25519)
     - `TokenBucketLimiter.consume`
   - Compute `ops/sec` and `avg us/op`, and write `reports/ci-report.md`.
2. **Create `.github/workflows/ci.yml`:**
   - Trigger on `push` and `pull_request`.
   - Run `python3 scripts/s5-markdown-hook.py` and `node scripts/ci-report.mjs`.
   - Upload `reports/ci-report.md`.
3. **Verify locally:**
   - Run `node scripts/ci-report.mjs` and confirm `reports/ci-report.md` is generated with all 124/124 tests passing.
