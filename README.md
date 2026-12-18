# `prime-server` — Sovereign Local-First Runtime & `.av` Mail

**Version:** `0.1.0`  
**Current-Chain Verdict:** `NOT_EVALUATED`

## Executive Summary

`prime-server` is the local-first HTTPS/DNS/WASM runtime gateway and sovereign `.av` mail server. It enforces offline `ML-DSA-87` catalog verification (`GET /api/attestations`), sandboxes polyglot `node.av` payloads (`POST /api/node/run`), bridges to `NodeRegistry.sol` over JSON-RPC (`POST /api/federation/anchor`), generates `AerSimulator` Q-SQD noise bounds (`POST /api/sqd/generate`), and implements the **E0–E12 Sovereign `.av` Email** stack (self-certifying `avmail:` addresses, Ed25519 identity contracts, authenticated mailbox/inbox, X25519+AES-GCM encryption, local policy, federation with key-rotation chains, production hardening, declared SMTP gateway boundary, lifecycle tombstone/reset, hardware-gated registration, data-flow egress gate, and multi-host peer lookup/replication).

## Current State

- **Runtime & Mail (E0–E12):** All 13 phases implemented in `src/` and `src/mail/`, with 15 test suites in `tests/`.
- **Production Hardening (E7):** Per-IP `TokenBucketLimiter` (`60` burst, `5/s` refill, `429` + `Retry-After`) on `POST /avmail/relay`, append-only JSONL audit log with size/file-count rotation (`<dataDir>/mail/audit/`), startup + 15-minute `runRetentionGc` interval, and cached `diskUsageBytes` + metrics on `GET /avmail/health`.
- **Governance & CI/CD:** S5 tensor-header pre-commit hook (`.githooks/pre-commit` → `scripts/s5-markdown-hook.py`), `.github/workflows/ci.yml`, and local benchmark/reporting harness (`scripts/ci-report.mjs` → `reports/ci-report.md`).
- **Repository State:** E0–E12 and CI/reporting additions are in the local working tree (`HEAD` at `d179d50`).

## Verified Test Results

- **Full Test Suite (`npm test`):** **124/124** `PASS` (`0` failed) across **15** suites (`~1.79 s`):
  - `server.test.ts` (7 tests): `LocalAnchor`, `PrimeServer` `botBudget`/WASM/PWEH, `AvDnsServer` `A`/`AAAA`, `gateDecide`, `runWasmBounded`, e2e HTTPS `.av`
  - `mail.address.test.ts` (11), `mail.canonical.test.ts` (9), `mail.schemas.test.ts` (13), `mail.identity.test.ts` (15), `mail.mailbox.test.ts` (9), `mail.message.test.ts` (8), `mail.crypto.test.ts` (6), `mail.policy.test.ts` (12), `mail.federation.test.ts` (14), `mail.hardening.test.ts` (4), `mail.gateway.test.ts` (4), `mail.lifecycle.test.ts` (2), `mail.hardware.test.ts` (4), `mail.dataflow.test.ts` (3), `mail.scale.test.ts` (3)
- **Benchmarks (`node --experimental-strip-types scripts/ci-report.mjs` → [reports/ci-report.md](reports/ci-report.md)):**
  - `canonicalObject (mailbox)`: `138,315 ops/s` (`7.23 us/op`)
  - `signMailboxContract (Ed25519)`: `4,491 ops/s` (`222.65 us/op`)
  - `verifyMailboxContract (Ed25519)`: `4,719 ops/s` (`211.91 us/op`)
  - `TokenBucketLimiter.consume`: `2,125,660 ops/s` (`0.47 us/op`)
- **S5 Governance Hook (`python3 scripts/s5-markdown-hook.py`):** `PASS` (`S5.1`–`S5.8`, attestation written to `attestations/s5-cone-check.json`).

## User Setup

Prerequisites: **Node.js 24+** (with `--experimental-strip-types`) and **Python 3**.

```bash
# 1. Install dependencies
npm install

# 2. Enable the S5 pre-commit hook
git config core.hooksPath .githooks

# 3. Run the full test suite
npm test

# 4. Run tests + benchmarks and generate reports/ci-report.md
node --experimental-strip-types scripts/ci-report.mjs

# 5. Start the server
npm start
```
