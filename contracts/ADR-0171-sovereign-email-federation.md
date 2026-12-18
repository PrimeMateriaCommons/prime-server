# ADR-0171: Sovereign `.av` Email — Federation (E6)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0167 (mailbox host), ADR-0168 (messages/receipts), ADR-0172 (SMTP gateway), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E2/E3 established single-host mailbox storage and message relay. E6 implements federation across multiple prime-server hosts: a mailbox contract lists one or more hosts, messages are content-addressed (mirrorable), store-and-forward queues handle unreachable hosts, and migration/key rotation preserve the address and old messages.

## Decision

### 1. Federation by contract, not DNS

- A mailbox contract's `hosts` field lists one or more prime-server URLs (locators, not authorities).
- A sender resolves the recipient's mailbox contract from their address book or the recipient's host, verifies the signature (E1), then submits the envelope to one of the listed hosts.
- No global directory or DNS requirement. `.av` DNS (existing `AvDnsServer`) resolves `*.av` to `127.0.0.1` locally but is not required for mail.

### 2. Multiple hosts

- Owner can list multiple prime-servers. Messages are content-addressed (`id = sha256(...)`), so mirrors can store identical envelopes.
- Recipient can pull from any listed host via authenticated inbox (E2).
- Sender may submit to any listed host; the accepting host issues the delivery receipt.

### 3. Store-and-forward

- If the recipient's host is unreachable, the sender's server queues the envelope until its `expires` time.
- The envelope is encrypted (E4); the queue host cannot read the body.
- Retry with exponential backoff; delivery receipt issued when the recipient host accepts.

### 4. Migration

- Changing hosts = new signed mailbox contract with updated `hosts` list (same generation/address).
- Old messages remain fetchable by message id from the old host until its retention expires (E7).
- Owner does not lose the address on migration (address is key-derived, not host-derived).

### 5. Key rotation

- Rotating the signing key creates a new generation → new address.
- Old mailbox contract includes a signed `prev` pointer to the previous generation.
- Old messages remain content-addressed and verifiable with the old key.
- New messages go to the new address; correspondents learn the new address via the `prev` chain or out-of-band petname update.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| DNS-based MX-style routing | Centralized, provider-lock-in, DNS is an attack surface |
| Single host per mailbox | Provider lock-in; host loss = mailbox loss |
| Blockchain-based address registry | Global authority; unnecessary complexity; not part of sovereign model |
| Server-to-server push without queueing | Unreachable host = lost mail; store-and-forward required |

## Consequences

**Positive:**
- Replaceable hosts; owner can migrate without losing address.
- Messages survive host loss (content-addressed, mirrorable).
- No DNS/global registry dependency.
- Queue host cannot read queued ciphertext (E4).

**Negative / tradeoffs:**
- Multiple hosts increase storage cost and consistency complexity (eventual consistency).
- Store-and-forward delays delivery when hosts are unreachable.
- Key rotation changes the address; correspondents must be notified.
- Old hosts may retain old messages beyond owner intent (retention policy needed, E7).

## Security considerations

- Sender must verify recipient mailbox contract signature before submitting to any host.
- Queue host is untrusted for confidentiality (ciphertext only) but trusted for availability.
- Migration contract must be signed by the owner key; server verifies address binding.
- `prev` pointers form an auditable rotation chain; broken chain = untrusted rotation.

## Verification

- Mailbox with multiple hosts: sender can submit to any listed host.
- Unreachable host → envelope queued until expiry; delivered when host returns.
- Migration preserves old messages fetchable by id from old host until retention expiry.
- Rotation: old messages verifiable with old key; new messages to new address.
- `prev` pointer chain validated on rotation.

Tests: `tests/mail.federation.test.ts`. Run `npm test`.
