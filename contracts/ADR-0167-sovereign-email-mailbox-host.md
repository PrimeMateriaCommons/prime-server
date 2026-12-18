# ADR-0167: Sovereign `.av` Email — Mailbox Host & Inbox Authentication (E2)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0166 (identity), ADR-0168 (messages/receipts), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E1 implemented identity: key generation, address derivation, mailbox contract signing/verification. E2 makes `prime-server` a mailbox host: it stores signed mailbox contracts by address and serves them publicly, while the inbox (stored messages) is gated behind owner authentication via a signed challenge using the mailbox owner key.

## Decision

### 1. Mailbox host endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| PUT | `/avmail/mailbox/{address}` | Owner signature (challenge-response) | Publish or update a signed mailbox contract |
| GET | `/avmail/mailbox/{address}` | Public | Fetch a mailbox contract by address |

### 2. Inbox authentication

- The inbox is **not public**. The owner authenticates to `GET /avmail/inbox/{address}` via a signed challenge:
  1. Client requests a nonce from the server (server-generated random value).
  2. Client signs `{ nonce, address, timestamp }` with the mailbox owner Ed25519 key.
  3. Server verifies the signature against `contract.owner_key`, checks the nonce is fresh and unused (nonce replay protection), and binds the session to `address`.
- Session is scoped to the mailbox address; the owner can only pull their own mailbox.
- Authentication is separate from message signatures and does not make the server an identity authority.

### 3. Storage

- Mailbox contracts stored at `<dataDir>/mail/mailboxes/<address>.av`.
- Contracts are signed objects; the server stores them as-is (no re-serialization) to preserve signature validity.

### 4. Authorization

- Only the holder of the owner key can publish/update a mailbox contract for an address.
- The server verifies `deriveAddress(owner_key, generation) == contract.address` before accepting a PUT (rejects impersonation).
- A new generation (key rotation) produces a new address; old contracts remain at their old addresses.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Password-based inbox auth | Shared secrets violate sovereign model; owner key is the identity |
| Server-issued session tokens bound to IP | IP binding breaks roaming; owner key is stronger |
| Public inbox with message-level encryption only | Traffic analysis + enumeration; inbox must be access-controlled |
| OAuth/OpenID Connect | External identity authority; violates no-global-authority invariant |

## Consequences

**Positive:**
- Owner key is the sole authentication factor; no passwords, no external IdP.
- Server cannot read inbox contents without owner proof (it stores ciphertext anyway per E4).
- Replaceable hosts: mailbox contract lists hosts; owner can migrate by re-signing.

**Negative / tradeoffs:**
- Signed-challenge auth adds a round-trip (nonce request + signed submission).
- Loss of owner key loses inbox access (declared residual; key recovery future work).

## Security considerations

- Nonce replay protection: server tracks used nonces with short TTL.
- Fail-closed: invalid signature, unknown address, stale nonce → 401/403.
- PUT to an address whose contract doesn't match derivation → reject (impersonation prevention).
- Rate limit on auth attempts (E7) to prevent brute force / nonce exhaustion.

## Verification

- Publish then fetch round-trips the signed contract unchanged.
- Unauthenticated inbox request → 401.
- Invalid owner signature on PUT → 403.
- Tampered contract (address mismatch) on PUT → 403.
- Nonce reuse → rejected.

Tests: `tests/mail.mailbox.test.ts`. Run `npm test`.
