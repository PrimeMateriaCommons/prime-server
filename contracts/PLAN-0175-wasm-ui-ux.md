<!-- s5-tensor: lambda=0.1333 irreducible=true transmission=local -->
# PLAN-0175: Production-Grade WASM UI/UX Implementation

## Phases

1. **U0 — WASM Shell & Static Serving:**
   - Add `ui/` crate (`wasm32-unknown-unknown`) and build script outputting to `dist/ui/`.
   - Serve `dist/ui/` from `prime-server` with strict CSP and `application/wasm` MIME type.
2. **U1 — Key Custody & Auth (E1, E2, E10):**
   - Client-side Ed25519/X25519 keygen, Passkey-wrapped unlock, and `/avmail/auth/*` challenge-response session flow.
3. **U2 — Sovereign Mail Client (E3–E6, E9, E11–E12):**
   - Inbox/compose/E2EE decrypt, policy editor, key rotation & tombstone/reset, and explicit `declassifyForTransmission` UX.
4. **U3 — Runtime, Trust & Federation Console:**
   - Live `/health`, `/avmail/health` (with `X-AV-Session`), `/dag`, `/api/attestations`, `/api/sqd/generate`, `/api/node/run`, and `/api/federation/*`.
5. **U4 — Production Polish & CI:**
   - WCAG 2.1 AA audit, PWA offline shell, Playwright/headless e2e tests, and WASM bundle size check in `.github/workflows/ci.yml`.
