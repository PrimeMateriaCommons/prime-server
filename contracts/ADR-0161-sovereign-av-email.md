# ADR-0161: Sovereign `.av` Email (`email.av`)

- **Status:** Accepted
- **Date:** 2026-12-10
- **Related:** ADR-0064 (`gate-decide`), ADR-0159 (`artifacts.av/`), ADR-0160 (`av-studio`)

## Context

Traditional email (SMTP/IMAP) relies on centralized mail relays, unauthenticated headers, and server-side plaintext storage. In the Sovereign Web stack, email is modeled as a signed, content-addressed `.av` artifact (`email.av`) delivered directly to the recipient's `prime-server` Vault.

## Decision

1. **Envelope (`email.av`)**:
   - Uses `PIRTM-AV 1` with `content_hash`, `holo_hash`, `source_hash` (sender's `.av` domain), `license: "Ξ-License v1.0"`, and `operator: "communication_v1"`.
   - `body` and `attachments` are base64-encoded inside `tensors:`.
2. **CSL-Gated Dropbox (`POST /api/mail/deliver`)**:
   - `prime-server` writes incoming `email.av` payloads to a staging file, runs `av-schema-validate --csl`, and **rejects** (`403 Forbidden`) any message failing `Ξ-License v1.0`, Operator Atlas, or `H_max <= 0.5` checks.
   - Verified messages are stored in `.prime-server/mail/inbox/<sha256>.av`.
3. **Console Workbench (`Communications`)**:
   - `av-studio` exposes `Communications` on the Left Knob (Vault-gated) with `Inbox`, `Outbox`, `Drafts`, and `Tombstones` on the Right Knob.

## Consequences

- Zero SMTP/IMAP attack surface; spam and coercive payloads are dropped at the CSL gate.
- Senders can issue `tombstone.av` retractions; recipients retain full local-first control.
