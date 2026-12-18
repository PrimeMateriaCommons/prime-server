# ADR-0173: Sovereign `.av` Email — Production Hardening (E7, Production Gate)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165–ADR-0172 (E0–E6 phases), `CONSTITUTION.md` (R1–R6, `NOT_EVALUATED` verdict), `VERIFICATION.md`

## Context

E0–E6 implement the sovereign mail protocol. E7 is the production gate: TLS everywhere, rate limiting, audit logging, retention/GC, backup/restore, key rotation drills, and observability. No mail feature ships to production without E7. The repository `NOT_EVALUATED` verdict is preserved; E7 does not claim formal protocol proof.

## Decision

### 1. TLS everywhere

- All `/avmail/*` endpoints served over TLS.
- `LocalAnchor` (offline Root CA for `.av` domains) or `AcmeAnchor` (Let's Encrypt for public exposure).
- `.av` domains pinned locally; certificate verification fails closed on mismatch.

### 2. Rate limiting

- Per-address + per-IP token bucket on `/avmail/relay`, `/avmail/inbox/*`, `/api/mail/deliver`.
- Defaults tuned to resist spam/flood without blocking legitimate low-volume sovereign mail.
- Rate-limit hits logged and alerted.

### 3. Audit logging

- Append-only structured audit log under `<dataDir>/mail/audit/`.
- Every relay, delivery receipt, recipient receipt, mailbox publish, revocation, auth failure, and rejection logged with: message id, addresses, timestamp, outcome.
- Logs rotated per retention policy; append-only structure + node signing makes tampering detectable.

### 4. Retention & garbage collection

- Configurable message/receipt retention per mailbox contract `expires`.
- Expired envelopes garbage-collected; old hosts retain old messages until their own retention expires.
- Backup includes `mailboxes/`, `messages/`, `blobs/`, `receipts/`, `gateway-trust/`, `audit/`.

### 5. Key rotation drill

- Owner rotates signing key → new generation → new address.
- Old messages remain verifiable with old key; `prev` chain preserved.
- Rotation drill verifies old + new addresses both work during transition.

### 6. Observability

- Structured logs; metrics on relay/inbox/receipt rates, rejections, latency.
- Health endpoint extended with mail status.
- Alerts: auth failure spikes, rate-limit hits, encryption failures, disk usage on `mail/`.

### 7. Constitution compliance (R1–R6)

- R1: Single authoritative model = `contracts/Sovereign email with.md` + ADR series; no second source.
- R2: Claim levels distinct; open claims (metadata anonymity, formal proof) measured, not restated as proof.
- R3: Every capability has a registered ID + scenario before implementation.
- R4: Nothing deferred/stubbed/flag-disabled.
- R5: Every public failure registered with exact refusal, rejecting scenario, replayed acceptance vector refused (planted-defect gate).
- R6: Locked production deps only.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| No rate limiting | Open to flood/spam abuse; production requirement |
| In-memory audit logs | Lost on restart; not tamper-evident |
| No retention policy | Unbounded storage growth; liability |
| Server-side read receipts | Server cannot prove read; only recipient can |

## Consequences

**Positive:**
- Production-grade security: TLS, rate limiting, audit, retention, observability.
- Tamper-evident audit trail; every mail action accountable.
- Backup/restore verified by drill.

**Negative / tradeoffs:**
- Audit logging adds storage and I/O overhead.
- Rate limiting requires tuning; false positives possible.
- Retention GC may delete messages owner still wants (mitigated by backup).

## Security considerations

- Fail-closed on all auth/validation failures.
- Audit log append-only; log signing prevents undetected tampering.
- Rate limits protect against enumeration and flooding.
- TLS certificates pinned locally; no reliance on public CAs for `.av`.

## Verification

- Rate limiting blocks flood; legitimate low-volume mail passes.
- Audit log append-only; every mail action has a log entry.
- Retention GC removes expired envelopes.
- Backup/restore drill of `mail/` succeeds.
- Key rotation drill succeeds; old messages still verifiable.
- Load + pen test on mail endpoints.

This phase is the production gate — no mail feature ships to production without E7.
