# ADR-0172: Sovereign `.av` Email — SMTP ↔ `.av` Gateway (Declared Legacy Boundary)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0161 (`email.av` CSL-gated dropbox), ADR-0162 (SMTP ↔ `.av` gateway), ADR-0165 (specification), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

**Closed mesh remains the native path.** When both endpoints are `.av`, mail flows natively over `/avmail/relay` (E3/E4) — no gateway, E2EE by default, no `via` field, green-lock badge.

This ADR is a **reversal of that closed-mesh default** for legacy interop only: the SMTP ↔ `.av` gateway (`/api/mail/deliver`, ADR-0161/ADR-0162) is an optional, declared **untrusted bridge**. Legacy recipients receive downgraded mail (not E2EE, origin unverified via yellow-bridge badge). The gateway is a declared compatibility layer, not part of the sovereign core.

This ADR formally declares the gateway as an **untrusted component** with a declared trust boundary.

## Decision

### 1. Gateway is separate and untrusted

- Lives outside `prime-server` core (self-hosted or third-party).
- Holds its own Ed25519 keypair; public key pinned locally by the vault owner via `GatewayTrust`.
- Declares `operator: "gateway_bridge_v1"` and a `bot_budget` (default 10) on every translated artifact.

### 2. Inbound flow (SMTP → Vault)

1. Recipient registers a public alias at the Gateway.
2. Legacy sender emails the alias via standard SMTP.
3. Gateway parses headers/body/attachments, wraps into `email.av` with `via: "<gateway>"` metadata.
4. Gateway signs with its Ed25519 key and POSTs to `POST /api/mail/deliver`.
5. `prime-server` verifies the gateway signature against the pinned key, runs `av-schema-validate --csl --quantum`, enforces `bot_budget <= 10`, replay protection, and stores to `.prime-server/mail/inbox/<sha256>.av`.

### 3. Outbound flow (Vault → SMTP)

1. User composes in Vault; `prime-server` wraps reply into `email.av` signed with user's local Ed25519 key.
2. POST to Gateway `POST /api/messages/outbound`.
3. Gateway verifies user signature, unwraps, translates to SMTP, delivers to legacy recipient.

### 4. Trust model & badging

- Gateway is **untrusted**: every inbound message carries `via` and `bot_budget`.
- Vault UI badges bridged messages with yellow bridge icon: "Received via external Gateway. Origin unverified."
- Direct `.av`↔`.av` messages carry a green lock badge (no `via` field).
- Revocation: owner may revoke a gateway's pinned key locally; `prime-server` drops all future messages from it (fail-closed).
- Bridged messages to legacy recipients are **not** end-to-end sovereign; declared trust boundary.

### 5. Relationship to native `/avmail/relay`

- Native `.av`↔`.av` mail uses `/avmail/relay` (E3/E4) — no gateway, E2EE by default.
- Gateway-translated mail uses `/api/mail/deliver` — declared untrusted boundary, not E2EE to legacy recipients.
- Both paths can coexist; the native path is preferred when both endpoints are `.av`.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| SMTP as core transport | Violates sovereign model (server-centric, relay metadata, provider lock-in) |
| Trusting the gateway as identity authority | Gateway compromise would forge identities; untrusted + pinned key + fail-closed revocation |
| Making gateway part of prime-server core | Core must remain gateway-agnostic; gateway is a declared compatibility layer |

## Consequences

**Positive:**
- Sovereign users can exchange mail with legacy internet users without surrendering vault sovereignty.
- Gateway compromise is contained: revocation is local, fail-closed, `bot_budget` limits blast radius.
- Direct `.av` path remains preferred and E2EE.

**Negative / tradeoffs:**
- Adds operational dependency on at least one gateway for legacy interop.
- Bridged messages are not E2EE to legacy recipients; declared residual.
- Legacy headers/metadata exposed to gateway; declared residual.

## Security considerations

- Fail-closed: invalid gateway signature, revoked key, `bot_budget > 10`, CSL gate failure → reject.
- Replay protection via content-hash digest.
- Gateway cannot forge sender signatures (user signs with own key for outbound).
- `via` field prevents gateway impersonation of another gateway.

## Verification

- Gateway-signed message passes CSL gate → stored in `inbox/`.
- Revoked gateway key → 403.
- `bot_budget > 10` → 403.
- Missing/invalid signature → 403.
- Duplicate digest → 409 (replay).

Tests: existing `tests/server.test.ts` email path + `tests/mail.gateway.test.ts`. Run `npm test`.
