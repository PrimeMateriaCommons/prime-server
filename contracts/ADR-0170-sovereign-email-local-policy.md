# ADR-0170: Sovereign `.av` Email — Local Mailbox Policy (E5)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Related:** ADR-0165 (specification), ADR-0168 (messages/receipts), ADR-0171 (federation), `contracts/Sovereign email with.md`, `CONSTITUTION.md`

## Context

E3 established message relay with signature and recipient-contract verification. E5 implements local mailbox policy: each mailbox contract declares an `accept` policy (`allowlist`/`request`/`stamp`/`open`), enforced at relay time by the recipient's host. There is no global reputation system — spam is a local mailbox policy problem.

## Decision

### 1. Policy envelope field

The `av/mailbox/v1` contract carries:

```json
"policy": { "accept": "allowlist | request | stamp | open", "receipt": "required | optional" }
```

- `accept` governs which inbound envelopes the host accepts at relay time.
- `receipt` governs whether a recipient receipt is required (`required`) or optional (`optional`).

### 2. Policy behaviors

| Policy | Behavior at relay time |
|---|---|
| `allowlist` | Only envelopes from listed sender addresses accepted; all others rejected |
| `request` | Sender must submit a signed introduction; owner approves before mail accepted |
| `stamp` | Sender includes a valid stamp (proof-of-work or token); server verifies |
| `open` | Accept all envelopes that pass signature + CSL gate; not recommended for public inboxes |

### 3. Rejection handling

- A rejection is recorded locally (audit log).
- A signed rejection receipt may be produced if the policy says so.
- **No backscatter:** the sender does not get a bounce unless the recipient policy explicitly allows it. Silent drop is the default.

### 4. Enforcement point

- Policy is enforced at relay time (`POST /avmail/relay`), before storage.
- The policy is a mailbox contract field, not a server-global setting — this is what makes spam local: the recipient decides, not a provider.
- The sender's host does not enforce the recipient's policy; the recipient's host does.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Global reputation/blocklist service | Central authority; violates sovereign model |
| Server-global spam settings | Removes recipient control; provider decides, not recipient |
| Requiring stamps for all policies | Too restrictive; `open` and `allowlist` are valid choices |
| Sending bounces for all rejections | Backscatter amplifies spam and reveals address existence |

## Consequences

**Positive:**
- Recipient controls who can reach them; no provider or global reputation service.
- Policy is auditable: it's a signed field in the mailbox contract.
- No backscatter by default; reduces noise and address harvesting.

**Negative / tradeoffs:**
- `allowlist` requires maintainance; legitimate new senders may be blocked until listed.
- `request` introduces latency (owner approval round-trip).
- `stamp` requires proof-of-work infrastructure; adds sender cost.
- No global reputation means new senders start with no reputation (by design).

## Security considerations

- Policy rejection happens before any ciphertext is stored — no storage of rejected mail.
- Rejection receipts (when produced) are signed by the server and reference the message id.
- Policy is only as strong as the recipient's mailbox contract signature (E1) — an attacker who compromises the owner key can change the policy.
- `open` policy is explicitly discouraged for public inboxes; declared as a configuration risk.

## Verification

- `allowlist` rejects non-listed senders; accepts listed senders.
- `open` accepts all valid envelopes.
- `stamp` requires valid stamp; rejects missing/invalid stamp.
- Rejection recorded locally; optional signed rejection receipt.
- No bounce sent unless recipient policy explicitly allows.

Tests: `tests/mail.policy.test.ts`. Run `npm test`.
