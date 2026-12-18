# ADR-0165: Sovereign `.av` Email — Specification (E0)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0164 (superseded monolith), ADR-0161 (`email.av` dropbox), ADR-0162 (SMTP ↔ `.av` gateway), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

`contracts/Sovereign email with.md` defines the sovereign mailbox model: mailbox contracts whose address is derived from the owner's Ed25519 key, content-addressed signed message envelopes, recipient and delivery receipts, per-recipient encrypted bodies/attachments, local mailbox policy, and authenticated inbox pull. E0 establishes the spec surface: the five contract schemas, the compact canonical mail form, address derivation, and the server endpoint inventory. Everything downstream (E1–E7) depends on this.

## Decision

### 1. Contract schemas (`av/mail/*`)

| Contract | `av:` schema | Purpose | Content-addressed? |
|---|---|---|---|
| Mailbox | `av/mailbox/v1` | Identity, hosts, encryption key, local policy; address derived from owner key | Signed (address-binding) |
| Message | `av/mail/v1` | Signed content-addressed envelope; `id = sha256(canonical unsigned envelope)` | Yes |
| Receipt (recipient) | `av/mail-receipt/v1` | Signed by recipient; proves client acceptance | Signed |
| Receipt (delivery) | `av/mail-delivery-receipt/v1` | Signed by server; proves host acceptance only | Signed |
| Policy | `av/mail-policy/v1` | Optional reusable signed policy document | Signed |

Fields and validation rules are defined in `src/mail/schemas.ts` (implemented in E0). Every field maps to `contracts/Sovereign email with.md`; additions/deletions require an ADR amendment.

### 2. Compact canonical mail form (`av/mail/v1`)

- Keys sorted recursively; single compact line (no whitespace-insensitive JSON).
- Only strings, booleans, integers (no floats), arrays, objects. `null` explicitly encoded as `"null"`.
- `sig` field excluded from canonical bytes; `messageId = sha256(canonical unsigned envelope)`.
- This is a **new canonicalization profile**, distinct from the av-sdk receipt layer's pretty-printed form. It requires its own field-reference audit and negative controls.

### 3. Address derivation

```
address = "avmail:" + base32( sha256( owner_public_key || mailbox_generation ) )
```

- `mailbox_generation` starts at 1. Key rotation → new generation → new address, with signed `prev` pointer.
- Human-readable names are petnames (local address-book labels), not global names. No global name authority.
- base32 is RFC 4648 (uppercase, padded), lowercased for stability.

### 4. Server endpoint inventory (`/avmail/*`)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| PUT | `/avmail/mailbox/{address}` | Owner signature | Publish/update signed mailbox contract |
| GET | `/avmail/mailbox/{address}` | Public | Fetch mailbox contract |
| POST | `/avmail/relay` | Sender signature | Submit encrypted envelope; verify signature + recipient contract + policy; store ciphertext; issue delivery receipt |
| GET | `/avmail/inbox/{address}` | Owner signed challenge | Owner-authenticated pull (`since` support) |
| GET | `/avmail/message/{id}` | Public (ciphertext only) | Fetch stored envelope by content id |
| POST | `/avmail/receipt` | Recipient signature | Submit recipient receipt |

Legacy gateway path `POST /api/mail/deliver` (ADR-0161/ADR-0162) remains the declared untrusted boundary, not the core.

### 6. Data layout

```
<dataDir>/mail/
  mailboxes/<address>.av
  messages/<message-id>.av
  blobs/<sha256>
  receipts/<message-id>/delivery.av
  receipts/<message-id>/recipient.av
  inbox/<sha256>.av            # legacy CSL-gated dropbox
  audit/                      # append-only structured audit log (E7)
```

## Registry / nickname decision (named, not silent)

The address form is **self-certifying only**: `avmail:` + base32(sha256(owner_public_key || generation)). There is no `email.av` registration service, no challenge-response binding flow, no PWA install page, and no nickname→address registry in E0–E7.

- Human-readable names are **petnames** — local address-book labels, not global names (per `contracts/Sovereign email with.md`).
- If a nickname registry returns, it is a **separate mapping layer** (nickname → self-certifying address) that does not change the `address` field or E1–E7. It needs its own ADR, challenge-response binding rule, and who-signs rule (self-sovereign old key vs. custodial registry) before it is implemented.
- The pairing hash collapses cleanly under self-certifying: the address *is* the fingerprint; no separate pairing receipt is needed.

This is a **deferral, not a drop** — the registry was articulated in the earlier design thread and remains a valid future scope, but it is not part of the mesh MVP.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Pretty-printed canonical form (av-sdk receipt style) | Whitespace-insensitive serialization risks signature/canonical-id divergence across implementations |
| Signature included in message-id bytes | Signature malleability: re-signing changes id |
| Global address registry | Violates no-global-authority invariant |
| Single host per mailbox | Provider lock-in; no migration path |

## Consequences

**Positive:**
- Self-certifying addresses; owner can verify any mailbox contract against its address.
- Content-addressed messages are deduped and mirrorable across hosts.
- Signature over canonical unsigned bytes prevents malleability.
- No SMTP/DNS/global-registry dependency in the core.

**Negative / tradeoffs:**
- New canonicalization profile must be audited separately (field-reference audit + negative controls).
- Key rotation changes the address (declared residual: old mail forwarded via `prev`).
- No metadata anonymity (server sees address, size, timing); declared residual.

## Security considerations

- Fail-closed: invalid schema, mismatched address binding, or failed signature → reject before storage.
- Canonical form must be stable across language implementations; cross-implementation test vectors required.
- Address derivation uses SHA-256 + base32; collision resistance inherited from SHA-256.

## Verification

- `canonicalEnvelope` stable across key order; `sig` excluded; any field/nested-field change changes `messageId`.
- `deriveAddress` deterministic; different generation/key → different address.
- All five schema validators accept well-formed contracts and reject malformed ones (strict unknown fields, enum validation, integer-only numbers, non-empty arrays).
- Planted-defect gate: a deliberately malformed envelope must be rejected with a documented refusal code and a replayed acceptance vector refused (constitution R5).

Tests: `tests/mail.canonical.test.ts`, `tests/mail.address.test.ts`, `tests/mail.schemas.test.ts`. Run `npm test`.
