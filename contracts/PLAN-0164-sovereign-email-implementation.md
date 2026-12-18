<!-- s5-tensor: lambda=0.0851 irreducible=true transmission=local -->
# Implementation Plan: Production-Grade Sovereign Email in `prime-server`

Implements **ADR-0165 through ADR-0173** (per-phase ADR series, superseding ADR-0164). Work is phased E0–E7 plus the declared gateway boundary (ADR-0172). Each phase has a deliverable, acceptance criteria, and a verification step. No stubs, no deferred capability behind a flag, no `TODO`s in shipped code.

## Repo state captured

- Stack: TypeScript + Node, `npm test` = `node --experimental-strip-types --test tests/*.test.ts`, `npm run build` = `tsc`.
- Existing email: `POST /api/mail/deliver` (CSL-gated `email.av` dropbox, ADR-0161) and `GatewayTrust` (pinned gateway keys, revocation, ADR-0162).
- Trust infra: `LocalAnchor` (offline Root CA TLS), `GatewayTrust`, `mlDsaVerifier` (Ed25519), `MerkleDag` (PWEH witness DAG), `AvResolver` (`.av` domain registry).
- Data dir convention: `.prime-server/` with `mail/inbox/`, `gateway-trust/`, `certs/`, `domains/`.
- `CONSTITUTION.md` R1–R6: single authoritative model, distinct claim levels, registered IDs need scenarios, no stubs/deferred capability, public failures registered with refusal + replayed acceptance vector, locked deps only.
- Verdict: `NOT_EVALUATED` preserved; this plan makes no formal-proof claim.

## ADR series (source of truth per phase)

| Phase | ADR | Scope |
|---|---|---|
| E0 | `ADR-0165-sovereign-email-specification.md` | Contracts, canonical mail form, address derivation, endpoint inventory |
| E1 | `ADR-0166-sovereign-email-identity.md` | Keygen, address derivation, mailbox contract signing/verification |
| E2 | `ADR-0167-sovereign-email-mailbox-host.md` | Mailbox publish/fetch, inbox authentication |
| E3 | `ADR-0168-sovereign-email-messages-receipts.md` | Signed envelope, content id, delivery + recipient receipts |
| E4 | `ADR-0169-sovereign-email-encryption.md` | Content-key encryption, per-recipient key wrap |
| E5 | `ADR-0170-sovereign-email-local-policy.md` | allowlist/request/stamp/open |
| E6 | `ADR-0171-sovereign-email-federation.md` | Multi-host, store-and-forward, migration, rotation |
| E7 | `ADR-0173-sovereign-email-production-hardening.md` | Production gate: TLS, rate limiting, audit, retention |
| Gateway | `ADR-0172-sovereign-email-smtp-gateway.md` | Declared untrusted legacy boundary (`/api/mail/deliver`) |

**E0 is complete** — implemented and `npm test` green (40/40). Files: `src/mail/canonical.ts`, `src/mail/schemas.ts`, `src/mail/address.ts`; tests: `tests/mail.canonical.test.ts`, `tests/mail.address.test.ts`, `tests/mail.schemas.test.ts`.

---

## Phase E1 — Identity: mailbox contract signing/verification (ADR-0166)

**Files:**
- `src/mail/identity.ts` — `signMailboxContract(contract, keypair)`, `verifyMailboxContract(contract)`, address binding check (`deriveAddress(owner_key, generation) == contract.address`).

**Acceptance:**
- Contract signed by owner key verifies against derived address.
- Wrong key or tampered field → verification fails (fail-closed).
- Address binding rejects contracts whose address != derivation.

**Verification:** `tests/mail.identity.test.ts`; `npm test`.

---

## Phase E2 — Mailbox host + inbox authentication (ADR-0167)

**Files:**
- `src/mail/mailbox.ts` — `PUT /avmail/mailbox/{address}` (publish/update signed contract), `GET /avmail/mailbox/{address}` (public fetch).
- `src/mail/auth.ts` — signed-challenge owner authentication: server issues nonce, owner signs with mailbox owner key, server verifies; session bound to mailbox address; nonce replay protection.
- Route registration in `src/server.ts` under `/avmail/*`; storage under `<dataDir>/mail/mailboxes/`.

**Acceptance:**
- Publish then fetch round-trips the contract unchanged.
- `GET /avmail/inbox/{address}` without valid owner signature → 401.
- Invalid signature on PUT → 403.
- Tampered contract (address mismatch) on PUT → 403.
- Nonce reuse → rejected.

**Verification:** `tests/mail.mailbox.test.ts`; `npm test`.

---

## Phase E3 — Message envelope + receipts + dedup (ADR-0168)

**Files:**
- `src/mail/message.ts` — `POST /avmail/relay` (verify sender signature, recipient mailbox contract, local policy, CSL gate; store ciphertext; issue server delivery receipt; dedup by message id), `GET /avmail/message/{id}`.
- `src/mail/receipt.ts` — `POST /avmail/receipt` (submit recipient receipt, verify signature, reference message id).
- Storage: `messages/<id>.av`, `blobs/<sha256>`, `receipts/<id>/delivery.av`, `receipts/<id>/recipient.av`.

**Acceptance:**
- Tampered envelope rejected at relay; tampered receipt rejected.
- Duplicate `POST /avmail/relay` with same message id → idempotent, returns existing receipt.
- Server delivery receipt signed by node key, references message id.
- `GET /avmail/message/{id}` → 404 for unknown id.

**Verification:** `tests/mail.message.test.ts`; `npm test`.

---

## Phase E4 — Encryption (server-opaque confidentiality) (ADR-0169)

**Files:**
- `src/mail/crypto.ts` — per-message content key (x25519), AES-256-GCM body/attachment encryption, content-key wrap to each recipient's `encryption_key`.
- Integration into `POST /avmail/relay` (encrypt before store) and `GET /avmail/message/{id}` (client decrypts; server never sees plaintext).

**Acceptance:**
- Server-side storage contains no plaintext body/subject/attachment name.
- Wrong recipient key → decryption fails.
- Round-trip: sender encrypts → server stores → recipient decrypts matches original.

**Verification:** `tests/mail.crypto.test.ts` (negative control: wrong recipient cannot decrypt); `npm test`.

---

## Phase E5 — Local mailbox policy (ADR-0170)

**Files:**
- `src/mail/policy.ts` — `allowlist`, `request`, `stamp`, `open` enforcement at relay time; rejection receipts; no backscatter unless policy allows.

**Acceptance:**
- `allowlist` rejects non-listed senders; `open` accepts; `stamp` requires valid PoW/token.
- Rejection recorded locally; optional signed rejection receipt.
- No bounce sent unless recipient policy explicitly allows.

**Verification:** `tests/mail.policy.test.ts`; `npm test`.

---

## Phase E6 — Federation (ADR-0171)

**Files:**
- `src/mail/federation.ts` — resolve recipient mailbox contract from address, submit to one of listed hosts, store-and-forward queue when host unreachable, migration (new hosts contract), key rotation (new generation + new address, `prev` pointer).

**Acceptance:**
- Mailbox with multiple hosts: sender can submit to any listed host.
- Unreachable host → envelope queued until expiry; delivered when host returns.
- Migration preserves old messages fetchable by id from old host until retention expiry.
- Rotation: old messages verifiable with old key; new messages to new address.
- `prev` pointer chain validated on rotation.

**Verification:** `tests/mail.federation.test.ts`; `npm test`.

---

## Phase E7 — Production hardening (production gate) (ADR-0173)

**Files:**
- `src/mail/ratelimit.ts` — per-address + per-IP token bucket on `/avmail/relay`, `/avmail/inbox/*`, `/api/mail/deliver`.
- `src/mail/audit.ts` — append-only structured audit log under `<dataDir>/mail/audit/`, rotated.
- `src/mail/retention.ts` — configurable retention/GC per mailbox contract `expires`.
- TLS everywhere: `LocalAnchor`/`AcmeAnchor` for `/avmail/*`; health endpoint extended with mail status.
- Observability: metrics on relay/inbox/receipt rates, rejections, latency; disk-usage alert on `mail/`.

**Acceptance:**
- Rate limiting blocks flood; legitimate low-volume mail passes.
- Audit log append-only; every mail action has a log entry.
- Retention GC removes expired envelopes; backup/restore drill of `mail/` succeeds.
- Key rotation drill succeeds; old messages still verifiable.

**Verification:** load + pen test on mail endpoints; log retention verified; `npm test`. This phase is the production gate — no mail feature ships to production without E7.

---

## Phase E8 (declared gateway boundary) — SMTP ↔ `.av` (ADR-0172 / ADR-0161)

No new core code; `POST /api/mail/deliver` already exists. Documented as untrusted, yellow-bridge badged, fail-closed revocation via `GatewayTrust`.

**Acceptance:** Gateway-signed message passes CSL gate → stored in `inbox/`; revoked gateway key → 403; `bot_budget > 10` → 403; missing/invalid signature → 403; duplicate digest → 409.

**Verification:** existing `tests/server.test.ts` email path + `tests/mail.gateway.test.ts`; `npm test`.

---

## Cross-cutting requirements (constitution R1–R6)

- **R1:** Single authoritative model = `contracts/Sovereign email with.md` + ADR series; no second source in prose/code/tests.
- **R2:** Claim levels distinct: imported facts (av-sdk receipt layer) reproduced from authority; built claims (envelope validation, dedup) constructed here; open claims (metadata anonymity, formal proof) measured, not restated as proof.
- **R3:** Every capability begins with a registered ID + scenario before implementation; `build` IDs name theorems proven by the model.
- **R4:** Nothing deferred/stubbed/flag-disabled.
- **R5:** Every public failure registered with exact refusal, rejecting scenario, replayed acceptance vector refused (planted-defect gate: malformed envelope → documented refusal).
- **R6:** Locked production deps only; no wildcard/path/Git/dev-only substitutes.

## Open residuals (named, not silent)

These are deliberate deferrals or open decisions, not oversights:

| Residual | State |
|---|---|
| Registry / nickname (`email.av` registration, challenge-response binding, PWA install page) | **Deferred** — self-certifying `avmail:` only in E0–E7. If it returns, it's a separate nickname→address mapping layer with its own ADR, binding rule, and who-signs rule (self-sovereign old key vs. custodial registry). |
| Resolution / TOFU pinning (address book → mailbox contract) | **Not in ADR series** — fold into E6 federation or add a separate ADR. |
| Tombstone / reset pairing | **Not in an ADR** — who-signs rule open (self-sovereign old key signs tombstone, vs. custodial registry). E6 covers migration and key rotation; tombstone/reset semantics are separate. |
| Transmission gate (`.av` stack outbound label gate) | **Stack open item** — not in the mail ADRs. Sending is a transmission action; the gate is the enforcement point. Still unaddressed by E0–E7. |
| Hardware upgrade (PUF/enclave, attestation, passkey UX) | **Deferred** — not in the ADR series; scale concern. |

## Verification commands

- `cd /run/media/multiplic/AGI/prime-forge/crates/prime-server && npm run build` (tsc)
- `npm test` (project tests)
- Planted-defect run per phase before marking complete.

## Definition of done

All phases E0–E7 implemented, tested, and `npm test` green; E8 documented as existing behavior. `CONFORMANCE.md` regenerated via `prism-code build` if the repo registers the mail model. Verdict remains `NOT_EVALUATED`.

## Note on `.av` domain / tinyurl registrar

ADR-0163 (`tinyurl-registrar`) is orthogonal to the mail phases. A `.av` domain (per `SPEC.md` `DOMAIN-AV 1`) can serve as a mailbox locator/alias in the `hosts` field of a mailbox contract, but the sovereign mail address itself is key-derived (`avmail:`), not domain-derived. No coupling between tinyurl/registrar and mail core.
