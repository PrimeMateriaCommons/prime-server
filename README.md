# `prime-server` — Sovereign Local-First Runtime

**Version:** `0.1.0`  
**Current-Chain Verdict:** `NOT_EVALUATED`

## Executive Summary
`prime-server` is the local-first HTTPS/DNS/WASM runtime gateway for `.av` domains. It enforces offline `ML-DSA-87` catalog verification (`GET /api/attestations`), sandboxes polyglot `node.av` payloads with path-traversal and environment-scrubbing guards (`POST /api/node/run`), bridges to `NodeRegistry.sol` over JSON-RPC (`POST /api/federation/anchor`, `GET /api/federation/verify/:address`), and generates live `AerSimulator` Q-SQD noise bounds (`POST /api/sqd/generate`).

## Verified Test Results
- **Server Test Suite (`HOME=/tmp npm test`):** `7/7` `PASS`
  - `LocalAnchor` offline `.av` certificate issuance & non-`.av` rejection
  - `PrimeServer` `botBudget`, WASM `.holo` execution, Six-Field PWEH witness
  - `AvDnsServer` `A` (`127.0.0.1`) & `AAAA` (`NOERROR`) queries
  - `gateDecide` fail-closed check & `runWasmBounded` timeout halt
  - End-to-end HTTPS `.av` request + PWEH DAG growth
- **Polyglot Extractor (`nodeExtractor.ts`):** Fail-closed `MISSING_NODE_RUNTIME` verified
- **Q-SQD (`generate_q_sqd.py` with `qiskit-aer`):** Generated `unstable_array: [2]` under depolarizing noise
