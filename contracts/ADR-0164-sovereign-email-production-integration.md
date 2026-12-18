# ADR-0164: Production-Grade Sovereign Email Integration for `prime-server`

- **Status:** Superseded (replaced by per-phase ADR series ADR-0165–ADR-0173)
- **Date:** 2026-12-17
- **Related:** ADR-0161 (`email.av` CSL-gated dropbox), ADR-0162 (SMTP ↔ `.av` gateway), ADR-0163 (tinyurl registrar), `contracts/Sovereign email with.md` (sovereign mailbox design), `CONSTITUTION.md` (R1–R6, `NOT_EVALUATED` verdict discipline)

## Context

`prime-server` already operates as a sovereign local-first HTTPS/DNS/WASM runtime for `.av` domains. Two email artifacts exist today:

1. `ADR-0161` (Accepted) — `POST /api/mail/deliver`: a CSL-gated `.av` email dropbox that verifies a pinned gateway key, enforces `bot_budget <= 10`, performs replay protection, runs `av-schema-validate --csl --quantum`, and writes to `.prime-server/mail/inbox/<sha256>.av`.
2. `ADR-0162` (Proposed) — an untrusted SMTP ↔ `.av` gateway bridge with pinned keys, `via`/`bot_budget` metadata, fail-closed revocation, and green-lock vs. yellow-bridge trust badging.

`contracts/Sovereign email with.md` defines a deeper sovereign mailbox model: mailbox contracts (`av/mailbox/v1`) whose address is derived from the owner's Ed25519 key, content-addressed signed message envelopes (`av/mail/v1`), recipient and delivery receipts, per-recipient encrypted bodies/attachments, local mailbox policy (`allowlist`/`request`/`stamp`/`open`), and authenticated inbox pull. It explicitly disclaims SMTP-as-core, global identity, metadata anonymity, and provider lock-in.

The gap: there is no single production-grade plan that unifies the legacy CSL-gated dropbox (gateway inbound), the native sovereign mailbox protocol, encryption at rest/in transit, authentication/authorization, rate limiting, audit logging, idempotency, retention, backup, key rotation, and observability into `prime-server`. This ADR closes that gap.

## Decision

`prime-server` integrates email services as a **sovereign mailbox host and relay** built on the `contracts/Sovereign email with.md` model, with the existing `ADR-0161` `/api/mail/deliver` preserved as the **declared, untrusted legacy gateway inbound path** (SMTP bridge per `ADR-0162`), not as the core mail protocol.

### 1. Core protocol (native `.av`↔`.av` mail)

Adopt the mailbox-contract model:

| Contract | `av:` schema | Purpose |
|---|---|---|
| Mailbox | `av/mailbox/v1` | Identity, hosts, encryption key, local policy; address = `avmail:` + base32(sha256(owner_public_key || mailbox_generation)) |
| Message | `av/mail/v1` | Signed content-addressed envelope; `id = sha256(canonical unsigned envelope)` |
| Receipt (recipient) | `av/mail-receipt/v1` | Signed by recipient; proves client acceptance |
| Receipt (delivery) | `av/mail-delivery-receipt/v1` | Signed by server; proves host acceptance only |
| Policy | `av/mail-policy/v1` | Optional reusable signed policy document |

Native endpoints (all under `/avmail`):

- `PUT /avmail/mailbox/{address}` — publish/update signed mailbox contract (owner-signed)
- `GET /avmail/mailbox/{address}` — fetch mailbox contract (public)
- `POST /avmail/relay` — submit encrypted envelope; server verifies sender signature, recipient mailbox contract, local policy; stores ciphertext; issues server delivery receipt
- `GET /avmail/inbox/{address}` — owner-authenticated pull (`since` support); signed-challenge auth with owner key
- `GET /avmail/message/{id}` — fetch stored envelope by content id
- `POST /avmail/receipt` — submit recipient receipt

### 2. Legacy gateway path (declared, untrusted boundary)

Keep `POST /api/mail/deliver` unchanged as the CSL-gated dropbox for gateway-translated SMTP mail (`ADR-0161`/`ADR-0162`). It is explicitly **not** the sovereign core: messages arriving here carry `via` and `bot_budget`, are badged as bridged (yellow bridge), and are not end-to-end sovereign unless the sender and recipient are both native `.av`.

### 3. Security baseline (production grade, fail-closed)

- **Fail-closed by default:** missing/invalid signatures, unknown mailbox, revoked keys, failed policy, failed CSL validation → reject; no silent fallback.
- **Authentication:** inbox access via signed challenge using the mailbox owner Ed25519 key; session bound to the mailbox address. TLS (LocalAnchor offline Root CA or AcmeAnchor) for all inbox/relay traffic.
- **Authorization:** owner key proves mailbox ownership; recipients can only pull their own mailbox; senders can only submit envelopes they signed.
- **Encryption:** body and attachments encrypted with a per-message content key, wrapped to each recipient's mailbox `encryption_key` (x25519-AES256-GCM). Server stores ciphertext only. If encryption is deferred for any deployment, the server is trusted for confidentiality and that **must be declared** in deployment docs (residual).
- **Content validation:** every inbound envelope passes the CSL gate (`av-schema-validate --csl --quantum`) and canonical-mail-form validation before storage. Malformed envelopes rejected at relay time; no backscatter unless recipient policy allows.
- **Idempotency:** message id is the content hash; duplicate `id` → dedup, return existing receipt (idempotent `POST /avmail/relay`).
- **Rate limiting:** per-address and per-IP token bucket on `/avmail/relay`, `/avmail/inbox/*`, and `/api/mail/deliver`; defaults tuned to resist spam/flood without blocking legitimate low-volume sovereign mail.
- **Audit logging:** structured log of every relay, delivery receipt, receipt submission, mailbox publish, revocation, rejection, and auth failure — with message id, addresses, timestamp, and outcome. Logs are append-only and rotated.
- **Input validation:** strict schema validation of all envelope fields; no floats in canonical form; bounded sizes for body/attachments/subject; rejection of path-traversal in storage keys.

### 4. Data layout (under `config.dataDir`)

```
.prime-server/
  mail/
    mailboxes/<address>.av          # signed mailbox contracts
    messages/<message-id>.av        # encrypted envelopes (content-addressed)
    blobs/<sha256>                  # encrypted bodies/attachments
    receipts/<message-id>/delivery.av   # server delivery receipt
    receipts/<message-id>/recipient.av  # recipient receipt
    inbox/<sha256>.av               # legacy CSL-gated dropbox (ADR-0161)
    staging/                        # pre-validation staging (purged after verdict)
  gateway-trust/                    # pinned gateway keys + revocations (ADR-0162)
  audit/                            # append-only structured audit log
  keys/                             # node Ed25519 signing key + TLS material
```

### 5. Build order (adapted from the design doc, production-gated)

| Phase | Deliverable | Acceptance | Gate |
|---|---|---|---|
| E0 | Canonical mail form, address derivation, four contract schemas; `/avmail/mailbox` publish+fetch | Contracts validate; field-reference audit; address derivation test | `prism-code check` |
| E1 | Identity: keygen, address derivation, mailbox contract signing/verification | Contract verifies against derived address; wrong key rejected | Unit test |
| E2 | Mailbox host + inbox auth: signed-challenge owner auth; unauthenticated inbox refused | Publish→fetch; 401 without valid owner signature | Integration test |
| E3 | Message + receipt: signed envelope, content-addressed id, server delivery receipt, recipient receipt, dedup | Tampered envelope rejected; tampered receipt rejected; duplicate id deduped | Integration test |
| E4 | Encryption: content-key body/attachment encryption, per-recipient key wrap | Server plaintext absent; wrong recipient cannot decrypt | Negative control |
| E5 | Policy: `allowlist`/`request`/`stamp`/`open`; rejection receipts; no backscatter | Policy rejections enforced at relay; negative controls | Integration test |
| E6 | Federation: multiple hosts, store-and-forward queue, migration, key rotation | Migration preserves old messages; host loss does not break address | Integration test |
| E7 | Production hardening: TLS everywhere, rate limiting, audit logging, retention, backup, key rotation, observability | Load + pen test; log retention verified; key rotation drill | Prod readiness review |
| E8 (optional) | SMTP ↔ `.av` gateway (`ADR-0162`) via `/api/mail/deliver` | Legacy interop; yellow-bridge badging; revocation drill | Declared trust boundary |

`E7` is the production-grade gate: no phase ships to production without it. The repository `NOT_EVALUATED` verdict is preserved; this ADR does not claim the mail protocol is formally proven (formal proof is future work per the design doc residuals).

### 6. Alternatives considered

| Alternative | Rejected because |
|---|---|
| SMTP as core transport | Violates sovereign model (server-centric, relay metadata exposure, provider lock-in); kept only as optional declared gateway (`ADR-0162`) |
| Global identity/reputation service | Violates mailbox-centric, no-global-authority invariant; spam stays local per-mailbox policy |
| Storing plaintext on server | Server must not read bodies; encryption required for server-opaque confidentiality |
| Server-issued read receipts | Server cannot prove read; only recipient-signed receipts prove client acceptance |
| Single host per mailbox | Provider lock-in; multiple hosts in mailbox contract enable migration/mirroring |

### 7. Consequences

**Positive:**
- Zero SMTP/IMAP attack surface in the core; no DNS or global registry dependency.
- Replaceable hosts; owner can migrate without losing address (key rotation changes address, declared).
- Server cannot read encrypted bodies; compromise limited to availability/policy enforcement.
- Local spam policy puts control in the recipient's hands, not a provider.
- Content-addressed messages are deduped and mirrorable across hosts.

**Negative / tradeoffs:**
- No metadata anonymity (server sees address, size, timing); declared residual.
- Key recovery not in MVP; loss of owner key loses the address; declared residual.
- Encryption complexity (key wrap per recipient) must be implemented correctly; negative controls required.
- Legacy SMTP interop requires the untrusted gateway; bridged messages are not E2EE to legacy recipients; declared trust boundary.
- `NOT_EVALUATED` verdict preserved until Phase 7 package is externally evaluated.

### 8. Security considerations

- Replay protection via content-hash message id + dedup; staging files purged after CSL verdict.
- Fail-closed: any unverifiable signature, revoked key, or failed policy rejects before storage.
- No open relay: `/avmail/relay` requires valid sender signature and a resolvable recipient mailbox contract.
- Rate limiting prevents inbox flooding and enumeration; auth failures logged and alerted.
- TLS certificate management via `LocalAnchor` (offline Root CA) or `AcmeAnchor`; `.av` domains pinned locally.
- Audit logs retained per retention policy; log tampering detectable via append-only structure + node signing.

### 9. Operational considerations

- Backup: `mailboxes/`, `messages/`, `blobs/`, `receipts/`, `gateway-trust/`, `audit/` included in node backup; restoration verified by drill.
- Retention: configurable message/receipt retention; expired envelopes garbage-collected per mailbox contract `expires`.
- Key rotation: owner rotates by issuing a new generation mailbox contract; old messages remain verifiable with the old key; `prev` pointer chain preserved.
- Observability: structured logs, metrics on relay/inbox/receipt rates, rejections, latency; health endpoint extended with mail status.
- Monitoring alerts: auth failure spikes, rate-limit hits, encryption failures, disk usage on `mail/`.

### 10. Verification

- Unit tests for address derivation, canonical mail form, signature verification, dedup, policy enforcement.
- Integration tests for all `/avmail` endpoints, TLS auth, fail-closed rejection, duplicate id, wrong-recipient decryption.
- Negative controls: tampered envelope, revoked gateway key, CSL gate failure, oversized attachment, missing owner signature.
- Planted-defect gate: a deliberately malformed envelope must be rejected with a documented refusal code and a replayed acceptance vector refused (constitution R5).
- Run `prism-code check` (register/model enforcement) and `npm test` (project tests); `prism-code build` regenerates `CONFORMANCE.md`.

## Superseded by

- `ADR-0165-sovereign-email-specification.md` (E0 — contracts, canonical form, address derivation, endpoints)
- `ADR-0166-sovereign-email-identity.md` (E1 — keygen, address derivation, mailbox contract signing)
- `ADR-0167-sovereign-email-mailbox-host.md` (E2 — mailbox publish/fetch, inbox authentication)
- `ADR-0168-sovereign-email-messages-receipts.md` (E3 — signed envelope, content id, receipts)
- `ADR-0169-sovereign-email-encryption.md` (E4 — content-key encryption, per-recipient key wrap)
- `ADR-0170-sovereign-email-local-policy.md` (E5 — allowlist/request/stamp/open)
- `ADR-0171-sovereign-email-federation.md` (E6 — multi-host, store-and-forward, migration, rotation)
- `ADR-0172-sovereign-email-smtp-gateway.md` (E7 — declared legacy gateway boundary)
- `ADR-0173-sovereign-email-production-hardening.md` (production gate — TLS, rate limiting, audit, retention)

## References

- `contracts/Sovereign email with.md` — sovereign mailbox design model
- `contracts/ADR-0161-sovereign-av-email.md` — CSL-gated `email.av` dropbox
- `contracts/ADR-0162-sovereign-mail-gateway.md` — SMTP ↔ `.av` gateway
- `CONSTITUTION.md` — R1–R6, verdict discipline
- `VERIFICATION.md` — `prism-code` acceptance boundary
