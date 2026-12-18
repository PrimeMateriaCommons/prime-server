# ADR-0166: Sovereign `.av` Email — Identity (E1)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0167 (mailbox host), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E0 defined the contract schemas, canonical mail form, and address derivation. E1 implements the identity layer: Ed25519 key generation, address derivation, mailbox contract signing, and signature verification. The mailbox contract is the root identity object; its address is cryptographically bound to the owner's public key.

## Decision

### 1. Key pair

- Signing algorithm: **Ed25519** (Node `crypto.sign`/`verify`, `ed25519`).
- The mailbox owner key signs all mailbox contracts for that address; a separate `encryption_key` (x25519) protects confidentiality (E4).
- Key material is stored by the owner client, not by the server. The server only verifies signatures; it never sees private keys.

### 2. Mailbox contract signing

- `signMailboxContract(contract, keypair)` produces `sig = { alg: "ed25519", key: <public key>, value: <signature> }` over the canonical JSON of the contract without `sig`.
- `verifyMailboxContract(contract)` verifies the signature and checks address binding: `deriveAddress(owner_key, generation) == contract.address`. Fail-closed on mismatch.
- The signed bytes exclude `sig` to prevent signature malleability (consistent with E0 canonical form).

### 3. Address binding (load-bearing)

- The address is derived from `(owner_public_key, generation)`.
- A contract whose address does not match the derivation is rejected — the server cannot be tricked into hosting a contract for an address it doesn't control.
- Key rotation: new generation → new address; old contract carries signed `prev` pointer for forwarding.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Server-generated key pairs | Server would control identity; violates sovereign model |
| RSA/ECDSA signing | Ed25519 is the stack standard (av-sdk receipt layer); smaller keys/signatures, faster |
| Including `sig` in signed bytes | Signature malleability |
| Deriving address from a human-chosen name | Global name authority required; violates petname principle |

## Consequences

**Positive:**
- Self-certifying mailbox address; anyone can verify the contract against the address.
- Server never handles private keys; compromise of server keys does not forge sender identities.
- Key rotation is explicit and auditable via `prev` chain.

**Negative / tradeoffs:**
- Loss of owner key = loss of address (declared residual; key recovery is future work).
- Rotation changes the address; correspondents must learn the new address.

## Security considerations

- Fail-closed: missing/invalid signature, address mismatch, or wrong key → reject.
- The server verifies but does not generate or store owner keys.
- Signing over canonical JSON (not raw object) prevents serialization divergence attacks.

## Verification

- Contract signed by owner key verifies against derived address.
- Wrong key or tampered field → verification fails.
- Address binding check rejects contracts whose address != derive(owner_key, generation).
- Rotated generation produces a new address; old contract still verifiable with old key.

Tests: `tests/mail.identity.test.ts`. Run `npm test`.
