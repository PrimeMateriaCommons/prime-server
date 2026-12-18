# ADR-0169: Sovereign `.av` Email — Encryption (E4)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0168 (messages/receipts), ADR-0171 (federation), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E2/E3 established the mailbox host and message flow with ciphertext storage. E4 implements the encryption that makes the server opaque: body and attachments are encrypted with a per-message content key, wrapped to each recipient's mailbox `encryption_key`. Without this, the server is trusted for confidentiality and that must be declared.

## Decision

### 1. Encryption profile

- **Algorithm:** x25519-AES256-GCM (content key + per-recipient key wrap).
- Per-message: generate a random 32-byte content key; encrypt body and each attachment with AES-256-GCM using the content key; store ciphertext in `blobs/<sha256>`.
- Per-recipient: wrap the content key to each recipient's mailbox `encryption_key` (x25519 public key from their mailbox contract). Each recipient gets their own wrapped content key.
- Envelope carries `body.ref` (sha256 of ciphertext blob) and `body.size`; attachments carry `ref`/`size`; `subject_ct` is itself encrypted.

### 2. Server-opaque confidentiality

- The server stores only ciphertext. It never sees plaintext body, subject, or attachment names.
- `GET /avmail/message/{id}` returns ciphertext; decryption is client-side using the recipient's private x25519 key to unwrap the content key.
- **If encryption is deferred for any deployment**, the server is trusted for confidentiality and that **must be declared** in deployment documentation (declared residual).

### 3. Encryption key separation

- The mailbox contract carries a separate `encryption_key` (x25519) distinct from `owner_key` (Ed25519 signing key). Signing proves authorship; encryption protects confidentiality.
- Key rotation of the signing key does not automatically rotate the encryption key; they are independent (address changes on signing-key rotation per E0).

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Server-side encryption with server-held keys | Server can read plaintext; violates sovereign confidentiality |
| PGP-style inline PGP/MIME | Not content-addressed; couples envelope format to crypto |
| Single content key shared with all recipients | No per-recipient access control; can't revoke one recipient |
| TLS-only (transport encryption) | Server still sees plaintext at rest; violates server-opaque requirement |

## Consequences

**Positive:**
- Server compromise reveals only ciphertext; cannot read bodies or subjects.
- Per-recipient key wrap means each recipient independently decrypts; no shared secret.
- Content-addressed ciphertext blobs are deduped across messages.

**Negative / tradeoffs:**
- Encryption key management complexity (per-recipient wrap, key rotation, recovery).
- Wrong recipient key → decryption failure (silent; by design).
- Server cannot perform server-side search/filter on content (declared limitation).

## Security considerations

- Content key must be random per message (CSPRNG); reuse breaks AES-GCM security.
- Wrapped content keys are bound to recipient's `encryption_key` at send time; if a recipient rotates their encryption key, old messages remain decryptable with their old private key.
- AES-GCM nonce must be unique per (key, message); use random 96-bit nonces.
- If encryption is not implemented, confidentiality against the server does not hold — declare this residual explicitly.

## Verification

- Server-side storage contains no plaintext body/subject/attachment name.
- Wrong recipient key → decryption fails.
- Round-trip: sender encrypts → server stores → recipient decrypts matches original.
- Encrypted blob ref matches sha256 of stored ciphertext.

Tests: `tests/mail.crypto.test.ts` (including negative control: wrong recipient cannot decrypt). Run `npm test`.
