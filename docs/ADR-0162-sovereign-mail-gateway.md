# ADR-0162: Sovereign Mail Gateway (SMTP ↔ `.av` Bridge)

- **Status:** Proposed
- **Date:** 2026-12-10
- **Related:** ADR-0161 (`email.av`), ADR-0064 (`gate-decide`), ADR-0159 (`artifacts.av/`), ADR-0160 (`av-studio`)

## Context

Pure `.av`-to-`.av` delivery (ADR-0161) leaves the sovereign web isolated from the legacy SMTP ecosystem (Gmail, Outlook). A bridge is required so sovereign users can exchange mail with standard internet users without surrendering Vault sovereignty, while keeping the Gateway an **untrusted** component with a declared `bot_budget`.

## Decision

### 1. Gateway is a separate, untrusted service
- Lives outside `prime-server` (may be self-hosted or third-party).
- Holds its own ed25519 keypair; its public key is pinned locally by the Vault owner.
- Declares `operator: "gateway_bridge_v1"` and a `bot_budget` (default 10) on every translated artifact.

### 2. Inbound Flow (SMTP → Vault)
1. Recipient registers a public alias at the Gateway (e.g. `alice@gateway.prism.com`).
2. Sender emails the alias via standard SMTP.
3. Gateway parses headers/body/attachments and wraps them into an `email.av` envelope with `via: "gateway.prism.com"` metadata.
4. Gateway signs with its ed25519 key and POSTs to recipient's `prime-server` at `POST /api/mail/deliver`.
5. `prime-server` verifies the Gateway signature against the pinned key, runs `av-schema-validate --csl`, and drops the message into `inbox/` only if it passes `Ξ-License v1.0`, Operator Atlas, and `H_max <= 0.5`.

### 3. Outbound Flow (Vault → SMTP)
1. User composes in Vault; `prime-server` wraps reply into `email.av` signed with the user's local ed25519 key.
2. POST to Gateway `POST /api/messages/outbound`.
3. Gateway verifies the user's signature, unwraps, translates to standard SMTP, and delivers to the legacy recipient.

### 4. Trust Model
- Gateway is **untrusted**: every inbound message carries `via` and `bot_budget`.
- Vault UI badges bridged messages with a yellow bridge icon and "Received via external Gateway. Origin unverified."
- Revocation: owner may revoke a Gateway's pinned key locally; `prime-server` drops all future messages from it (fail-closed).
- Direct `.av`↔`.av` messages carry a green lock badge (no `via` field).

### 5. Console UI (`av-studio`)
- `Default -> Message Router` shows per-message trust badge (green lock vs. yellow bridge).
- `CRM -> Communication Logs` supports filtering out bridged (legacy) messages.
- `Message Router` added to `RIGHT_OPTIONS.Default` (ADR-0160 amendment).

### 6. Decentralized Alternative (no Gateway)
- When both endpoints are `.av`, `prime-server` resolves the recipient's address via the public `.av` registry/IPFS and pushes `email.av` directly over an encrypted socket, bypassing the Gateway entirely.

## Consequences
- Sovereign users can communicate with the legacy web without surrendering Vault sovereignty.
- Gateway compromise is contained: revocation is local, fail-closed, and `bot_budget` limits blast radius.
- Adds operational dependency on at least one Gateway for legacy interop; direct `.av` path remains preferred.

## Implementation Plan
See `docs/plans/sovereign-mail-gateway.md`.