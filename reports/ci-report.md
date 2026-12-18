# prime-server CI & Benchmark Report

- **Timestamp:** 2026-12-18T09:19:38.423Z
- **Git HEAD:** `d179d50`
- **Test Suite:** 124/124 passed (0 failed) across 15 suites in 1786.4 ms

## Benchmarks

| Benchmark | Iterations | Total (ms) | Throughput (ops/s) | Avg (us/op) |
| --- | ---: | ---: | ---: | ---: |
| canonicalObject (mailbox) | 1000 | 7.23 | 138315 | 7.23 |
| signMailboxContract (Ed25519) | 500 | 111.33 | 4491 | 222.65 |
| verifyMailboxContract (Ed25519) | 500 | 105.95 | 4719 | 211.91 |
| TokenBucketLimiter.consume | 10000 | 4.70 | 2125660 | 0.47 |
