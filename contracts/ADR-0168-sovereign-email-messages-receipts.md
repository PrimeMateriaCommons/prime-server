# ADR-0168: Sovereign `.av` Email — Messages & Receipts (E3)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0167 (mailbox host), ADR-0169 (encryption), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E1/E2 established identity and the mailbox host. E3 implements the core message flow: signed content-addressed envelopes, server delivery receipts, recipient receipts, and idempotent dedup by message id. This is the heart of "delivered" vs. "received" semantics.

## Decision

### 1. Message envelope (`av/mail/v1`)

```
POST /avmail/relay
```

- Sender submits a signed, encrypted envelope. Server verifies:
  1. Sender signature over canonical unsigned envelope (Ed25519).
  2. Recipient mailbox contract exists and its signature verifies (E1).
  3. Local mailbox policy accepts the sender (E5).
  4. CSL gate passes (`av-schema-validate --csl --quantum`).
- Message `id = sha256(canonical unsigned envelope)` — content-addressed.
- Duplicate `id` → idempotent: return existing delivery receipt, do not re-store.
- Server stores ciphertext only (E4 encryption applies).

### 2. Message retrieval

```
GET /avmail/message/{id}
```

- Returns the stored envelope (ciphertext) by content id. Public fetch of ciphertext; decryption is client-side (E4).
- 404 if unknown id.

### 3. Receipts

| Kind | Signed by | Proves | Endpoint |
|---|---|---|---|
| Server delivery receipt | prime-server node key | Host accepted the envelope | issued at relay time |
| Recipient receipt | Recipient owner key | Recipient's client accepted the message | `POST /avmail/receipt` |

- Delivery receipt: `{ av: "av/mail-delivery-receipt/v1", message, recipient, received_at, sig }`. Stored at `receipts/<message-id>/delivery.av`.
- Recipient receipt: `{ av: "av/mail-receipt/v1", message, recipient, received_at, sig }`. Stored at `receipts/<message-id>/recipient.av`.
- Both reference the message id; tampering breaks the signature.

### 4. Delivery semantics

- **Delivered** = host accepted (delivery receipt issued).
- **Received** = recipient verified + decrypted (recipient receipt).
- **Read** = optional recipient receipt; server never claims read.
- At-least-once: sender retries; recipient dedupes by message id.
- No backscatter: rejections/bounces only if recipient policy explicitly allows.

### 5. Storage layout

```
<dataDir>/mail/
  messages/<message-id>.av           # encrypted envelope
  blobs/<sha256>                     # encrypted bodies/attachments
  receipts/<message-id>/delivery.av  # server delivery receipt
  receipts/<message-id>/recipient.av # recipient receipt
```

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Server-assigned message ids | Content-addressed ids enable dedup, mirroring, and tamper detection |
| Server-issued read receipts | Server cannot prove read; only recipient can |
| Immediate synchronous delivery to client | Recipient may be offline; store-and-forward is required |
| Exactly-once delivery | Impossible in distributed store-and-forward; at-least-once + dedup is correct |

## Consequences

**Positive:**
- Content-addressed messages are deduped and mirrorable across hosts.
- Tamper detection: any byte change changes id and invalidates signature.
- Clear distinction between delivery (server) and receipt (recipient) trust levels.
- Idempotent relay prevents duplicate storage on retries.

**Negative / tradeoffs:**
- "Received" requires recipient client action; silent delivery is indistinguishable from non-delivery without a receipt.
- Retry logic lives in the sender client, not the server.

## Security considerations

- Fail-closed: invalid signature, unknown recipient contract, failed CSL gate → reject before storage.
- No open relay: relay requires valid sender signature + resolvable recipient contract.
- No backscatter unless recipient policy allows.
- Delivery receipt does not claim confidentiality or read status; that distinction is declared.

## Verification

- Tampered envelope rejected at relay; tampered receipt rejected.
- Duplicate POST /avmail/relay with same id → idempotent, returns existing receipt.
- Server delivery receipt signed by node key, references message id.
- GET /avmail/message/{id} returns 404 for unknown id.

Tests: `tests/mail.message.test.ts`. Run `npm test`.
