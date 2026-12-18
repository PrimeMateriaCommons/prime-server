<!-- s5-tensor: lambda=0.1304 irreducible=true transmission=local -->
# ADR-0175: Production-Grade WASM UI/UX for `prime-server`

- **Status:** Proposed
- **Date:** 2026-12-18
- **Context:** `prime-server` exposes local-first HTTPS/DNS/WASM runtime endpoints (`/health`, `/dag`, `/api/attestations`, `/api/node/run`, `/api/federation/*`, `/api/sqd/generate`, `/api/domains*`) and the E0–E12 Sovereign `.av` Email API (`/avmail/*`, `/api/mail/deliver`), but has no unified user interface.

## Decision

Build a production-grade, local-first **WebAssembly (WASM) UI/UX** served directly by `prime-server` over `LocalAnchor` HTTPS:

1. **Architecture:** Compile a Rust/WASM (e.g. `leptos` / `yew` / `egui-web`) SPA into static `.wasm` + minimal loader assets, served with strict Content-Security-Policy (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`). The UI calls only `prime-server`; `prime-server` is the proxy for external resolution (TinyURL, peers, federation).
2. **Client-Side Key Custody:** All mailbox owner keys (Ed25519) and encryption keys (X25519) remain client-side in WebCrypto/IndexedDB initially (extractable by the local user), with E10's Passkey/WebAuthn hardware-wrapped unlock as the deferred upgrade; `prime-server` never receives raw private keys.
3. **Full Capability Coverage:**
   - **Runtime & Trust Dashboard:** `/health`, `/dag` Merkle integrity, `/api/attestations` (`ML-DSA-87`), `/api/sqd/generate` Q-SQD noise bounds, `/api/node/run` sandboxed execution.
   - **Domain & Federation Console:** `/api/domains*` (with `X-AV-Session`), `/api/federation/anchor` & `verify/:address`.
   - **Sovereign `.av` Mail Client (E0–E12):** This ADR un-defers E8 (the mail client) — the client is the WASM UI, not a separate PWA. Includes identity/keypair management, mailbox contract publishing, authenticated inbox, compose/relay, policy editor (`open`/`allowlist`/`request`/`stamp`), federation queue/rotation, lifecycle tombstone/reset, data-flow egress declassification (`processing` → `transmission-authorized`), and `/avmail/health` telemetry. *(Phase-staged deferrals: client-side E2EE compose/decrypt and `declassified_reason` UI input are deferred to a follow-up phase.)*
4. **Accessibility & UX:** WCAG 2.1 AA keyboard navigation, offline-first PWA manifest + service worker, and explicit trust-boundary badges (e.g. yellow-bridge badge for `POST /api/mail/deliver` SMTP gateway).

## Consequences

- Zero external CDN/SaaS dependencies; the entire UI runs locally in the browser against `https://*.av`.
- Requires a reproducible `wasm32-unknown-unknown` build step wired into `.github/workflows/ci.yml` (a new workflow file in `crates/prime-server`, separate from the root S0 workflow set).
- `transmission=local` in the S5 header is required (no omitted default; fail-closed) and denotes the host-only authorization state (`local`, equivalent to `accessible` in earlier F1 notes — host-only processing, never transmitted). `scripts/s5-markdown-hook.py` is a declared vendored snapshot of `apps/.av/scripts/s5-markdown-hook.py`; future enum/regex updates must be applied to both.
