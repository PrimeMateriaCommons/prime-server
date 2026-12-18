# Sovereign email with `.av` and `prime-server` — architecture overview

This is a design overview, not an implementation claim. The pieces that already exist in the stack are the `av-sdk` receipt layer (Ed25519 sign/verify, content-addressed receipts, keygen) and the prime-server service layer. The mail layer itself is new. The design keeps the same discipline used throughout: **no SMTP dependency, no global identity authority, no provider lock-in, content-addressed objects, signed receipts, fail-closed policy, and every residual declared.**

---

## 1. What “sovereign email” means here

Sovereign email is **mailbox-centric, not server-centric**:

| Conventional email | Sovereign `.av` email |
|---|---|
| Identity is an address at a domain; the domain/provider owns it | Identity is a keypair; the address is derived from the public key |
| SMTP pushes messages through relays you do not control | The recipient’s mailbox host stores encrypted envelopes; the recipient pulls |
| The server is the authority | The server is a **host and relay**; it is replaceable |
| Trust is TLS + domain reputation | Trust is sender signatures + content addressing + recipient receipts |
| Spam is a global reputation problem | Spam is a **local mailbox policy** problem |
| Metadata is visible to every relay | Metadata is minimized; what remains is declared |

The non-goals are as important as the goals: this is not a replacement for SMTP interoperability, not a global directory, not a blockchain, and not a claim of metadata anonymity. A legacy SMTP gateway can exist later as a declared compatibility layer, not as the core.

---

## 2. Trust model and roles

| Role | What it is | What it can do | What it cannot do |
|---|---|---|---|
| **Owner** | The human with the private key | Authorize mailbox, send, receive, migrate, revoke | Be impersonated without the key |
| **Prime-server** | Mailbox host and relay | Store ciphertext, validate signatures, enforce mailbox policy, issue delivery receipts | Read encrypted bodies, forge sender signatures, be the identity authority |
| **Sender** | Any `.av` address | Sign and submit an envelope | Send without a valid signature or against recipient policy |
| **Recipient** | The mailbox owner | Fetch, verify, decrypt, issue a recipient receipt | Be forced to accept; policy can reject |
| **Relay peer** | Another prime-server | Store-and-forward when the recipient host is unreachable | Read the body; alter the envelope without detection |

The key property: **the server is trusted for availability and policy enforcement, not for identity or confidentiality.** If the server is compromised, it can withhold or drop mail, but it cannot forge a sender or read an encrypted body. If confidentiality must hold even against the server, encryption is required — and that must be declared, not assumed.

---

## 3. Identity and addressing

### Address derivation

```
address = "avmail:" + base32( sha256( owner_public_key || mailbox_generation ) )
```

- The address is **self-certifying**: anyone who has the address can verify that a mailbox contract claiming that address is signed by the key that derives it.
- `mailbox_generation` starts at 1; a key rotation creates a new generation and a new address, with a signed `prev` pointer so old mail can be forwarded.
- Human-readable names are **petnames** — local address-book labels, not global names. There is no global name authority.

### Mailbox contract

The mailbox is the root object. It is a signed `.av` contract:

```json
{
  "av": "av/mailbox/v1",
  "address": "avmail:...",
  "owner_key": "ed25519:...",
  "generation": 1,
  "hosts": ["https://mail.example"],
  "encryption_key": "...",
  "policy": {
    "accept": "allowlist | request | stamp | open",
    "receipt": "required | optional"
  },
  "created": "2026-...",
  "expires": "2027-...",
  "prev": null,
  "sig": { "alg": "ed25519", "key": "...", "value": "..." }
}
```

- `hosts` is a **locator**, not an authority. The owner can list one or more prime-servers. Changing hosts is a new signed mailbox contract; no provider lock-in.
- `policy` is local. There is no global spam reputation.
- `encryption_key` is separate from the signing key. The signing key proves authorship; the encryption key protects confidentiality.

The mailbox contract is published to the chosen prime-server(s) and is fetchable by address. A sender resolves the recipient’s mailbox contract from their address book or from the recipient’s host, then verifies the signature before sending.

---

## 4. The `.av` mail object model

Three core contracts, plus optional policy and receipt contracts:

| Contract | Purpose | Content-addressed? |
|---|---|---|
| `av/mailbox/v1` | Identity, hosts, encryption key, local policy | Signed; address derived from key |
| `av/mail/v1` | One message envelope | Yes — `id = sha256(canonical envelope without signature)` |
| `av/mail-receipt/v1` | Recipient acknowledgement | Signed; references message id |
| `av/mail-delivery-receipt/v1` | Server acceptance acknowledgement | Signed by server; weaker than recipient receipt |
| `av/mail-policy/v1` | Optional reusable policy document | Signed by owner |

### Message envelope

```json
{
  "av": "av/mail/v1",
  "from": "avmail:...",
  "to": ["avmail:..."],
  "thread": "sha256:...",
  "created": "2026-...",
  "expires": "2026-...",
  "subject_ct": "base64...",
  "body": { "alg": "x25519-aes256gcm", "ref": "sha256:...", "size": 1234 },
  "attachments": [
    { "name_ct": "base64...", "ref": "sha256:...", "size": 5678, "media_type": "..." }
  ],
  "policy": { "receipt": "required" },
  "sig": { "alg": "ed25519", "key": "...", "value": "..." }
}
```

- `id` is **not** inside the signed bytes; the signature is over the canonical envelope without `sig`. The message id is the SHA-256 of those canonical bytes. This avoids signature malleability.
- `body` and attachments are **content-addressed blobs**. The envelope carries the hash; the actual bytes are encrypted and stored by the host or a content-addressed store.
- `thread` is the message id of the parent; threads are a DAG of content-addressed messages, not a server-assigned thread id.
- `subject_ct` is encrypted; the server may need only `to` for routing, not the subject.

**Canonicalization:** the envelope must have a declared canonical form before hashing and signing. The existing `av-sdk` receipt layer uses a pretty-printed canonical form; email should use a **compact canonical mail form** (`av/mail/v1`) — string-only fields or explicitly typed fields, sorted keys, no floats. This is a new canonicalization profile and must have its own field-reference audit and negative controls.

### Receipts

```json
{
  "av": "av/mail-receipt/v1",
  "message": "sha256:...",
  "recipient": "avmail:...",
  "received_at": "2026-...",
  "sig": { "alg": "ed25519", "key": "...", "value": "..." }
}
```

A **recipient receipt** is signed by the recipient’s key and proves the recipient’s client accepted the message. A **server delivery receipt** proves only that the server accepted the envelope; it does not prove the recipient read it. Both are recorded, and the distinction is declared.

---

## 5. Prime-server responsibilities

`prime-server` becomes the **mailbox host and relay**, not the mail authority. It has four jobs:

| Job | What it does | What it must not do |
|---|---|---|
| **Mailbox host** | Stores signed mailbox contracts by address; serves them | Claim to be the identity authority |
| **Relay** | Accepts signed encrypted envelopes; validates signature, recipient mailbox contract, and local policy; stores | Read encrypted bodies |
| **Inbox service** | Serves envelopes to the authenticated mailbox owner | Release messages to anyone without owner proof |
| **Receipt service** | Records server delivery receipts and recipient receipts | Forge recipient receipts |

### Conceptual endpoints

```
POST /avmail/mailbox                  publish or update a signed mailbox contract
GET  /avmail/mailbox/{address}        fetch mailbox contract (public)
POST /avmail/relay                    submit an encrypted envelope
GET  /avmail/inbox/{address}          owner-authenticated pull; supports `since`
GET  /avmail/message/{id}             fetch a stored envelope by content id
POST /avmail/receipt                  submit a recipient receipt
```

The server does not need SMTP, DNS, or a global registry. It stores:

```
mailboxes/<address>.av
messages/<message-id>.av          # encrypted envelope
blobs/<sha256>                    # encrypted bodies and attachments
receipts/<message-id>/<kind>.av
```

`prime-server` can be run by the user, by a small group, or by a hosting provider. A mailbox contract can list multiple hosts; the recipient can pull from any of them. If a host disappears, the owner re-signs a new mailbox contract pointing at another host; messages remain content-addressed and can be mirrored.

### Authentication to the inbox

The inbox is not public. The owner authenticates with a signed challenge using the mailbox owner key; the server returns only envelopes addressed to that mailbox. This is separate from message signatures and does not make the server an identity authority.

---

## 6. Message lifecycle

```
author → seal → submit → host accepts → recipient pulls → verify → decrypt → receipt
```

| Stage | What happens | What is signed / checked |
|---|---|---|
| **Author** | Sender composes body, subject, attachments | Nothing yet |
| **Seal** | Body and attachments are encrypted; envelope is canonicalized; sender signs canonical envelope | Sender signature; message id = hash of canonical unsigned envelope |
| **Submit** | Sender’s prime-server relays envelope to one of the recipient’s hosts | Server verifies sender signature, recipient mailbox contract signature, and policy |
| **Host accepts** | Server stores encrypted envelope and issues a server delivery receipt | Server signature on acceptance; no claim of read |
| **Recipient pulls** | Recipient authenticates to inbox and fetches by message id | Recipient verifies sender signature and message id |
| **Verify** | Recipient verifies mailbox contract, signature, expiry, policy | Sender signature; address binding; no replay |
| **Decrypt** | Recipient unwraps content key and decrypts body/attachments | Encryption profile; no server involvement |
| **Receipt** | Recipient signs a receipt and submits it | Recipient signature; sender can verify |

**Delivery semantics:** at-least-once. Sender retries; recipient deduplicates by message id. “Delivered” means the host accepted; “received” means the recipient verified and decrypted; “read” is an optional recipient receipt, not a server claim.

---

## 7. Confidentiality, integrity, and metadata

### Integrity

- **Sender signature** over the canonical unsigned envelope. The server and recipient verify it.
- **Message id = content hash.** Any byte change changes the id and invalidates the signature.
- **Mailbox contract signature** by the owner key. The address is derived from that key.
- **Receipts** are signed and reference the message id.

### Confidentiality

- The body and attachments are encrypted with a **content key**; the content key is wrapped to each recipient’s encryption key.
- The server stores only ciphertext. It cannot read the body if encryption is implemented.
- **If encryption is deferred, the server is trusted for confidentiality** — that must be declared. The sovereign claim does not hold against a malicious host without encryption.

### Metadata

The server necessarily sees:

- recipient mailbox address (for routing),
- message size and timing,
- sender address if it is in the clear envelope,
- message id and thread id.

Full metadata anonymity requires cover traffic, sealed sender, or a mixnet — those are **not** part of the MVP and must be declared as residual. The design minimizes metadata where it can: subject and body are encrypted; attachments are content-addressed and encrypted; the server does not need the subject to route.

---

## 8. Spam and local policy

There is no global reputation system. Each mailbox contract declares a local `accept` policy:

| Policy | Behavior |
|---|---|
| `allowlist` | Only listed addresses accepted; others rejected |
| `request` | Sender must submit a signed introduction; owner approves before mail is accepted |
| `stamp` | Sender includes a valid stamp (proof-of-work or token); server verifies |
| `open` | Accept all; not recommended for a public inbox |

The server enforces the policy at relay time. A rejection is recorded locally and may produce a signed rejection receipt if the policy says so. There is no backscatter: a sender does not get a bounce unless the recipient policy explicitly allows it.

The policy is a **mailbox contract field**, not a server-global setting. This is what makes spam local: the recipient decides, not a provider or a global reputation service.

---

## 9. Federation, migration, and availability

- **Federation by contract, not by DNS.** A mailbox contract lists its hosts. A sender resolves the contract, then submits to a host. No global directory is required.
- **Multiple hosts.** The owner can list more than one prime-server. Messages are content-addressed, so mirrors can store the same envelopes; the recipient can pull from any host.
- **Store-and-forward.** If the recipient host is unreachable, the sender’s server queues the envelope until expiry. The envelope is encrypted; the queue host cannot read it.
- **Migration.** Changing hosts is a new signed mailbox contract. Old messages remain fetchable by message id from the old host until its retention expires. The owner does not lose the address unless they rotate the key and create a new generation.
- **Key rotation.** A new generation changes the address. The old mailbox contract includes a `prev` pointer and a signed redirect; old messages remain content-addressed and can still be verified with the old key. New messages go to the new address.
- **Availability is the host’s responsibility.** The protocol does not guarantee storage; the owner can mirror, archive, or run their own host. This is declared.

---

## 10. Build order

| Phase | Deliverable | Acceptance |
|---|---|---|
| **E0 — Spec** | `av/mailbox/v1`, `av/mail/v1`, `av/mail-receipt/v1`, `av/mail-policy/v1` contracts; canonical mail form; address derivation; server endpoints | Contracts validate; field-reference audit; address derivation test |
| **E1 — Identity** | Keygen, address derivation, mailbox contract creation and signing | A mailbox contract verifies against its address; wrong key rejected |
| **E2 — Mailbox host** | `prime-server` mailbox publish/fetch; inbox authentication | Publish then fetch; unauthenticated inbox refused |
| **E3 — Message and receipt** | Signed envelope, content-addressed message id, server delivery receipt, recipient receipt | Tampered envelope rejected; tampered receipt rejected; duplicate id deduped |
| **E4 — Encryption** | Content-key encryption of body/attachments; key wrap per recipient; server cannot decrypt | Server-side plaintext absent; wrong recipient cannot decrypt |
| **E5 — Policy** | `allowlist`, `request`, `stamp`; rejection receipts; no backscatter | Policy rejections enforced; negative controls |
| **E6 — Federation** | Multiple hosts, store-and-forward, migration, key rotation | Mailbox migration preserves old messages; host loss does not break address |
| **E7 — Optional gateway** | SMTP ↔ `.av` gateway; declared trust boundary | Gateway translates; legacy recipients do not receive E2EE; declared |

---

## 11. What is not claimed

- **No SMTP compatibility in the core.** A gateway is optional and is a separate trust boundary.
- **No global identity or reputation.** Addresses are keys; spam policy is local.
- **No metadata anonymity.** The server sees routing metadata; sealed sender/mixnet is future work.
- **No provider lock-in.** The mailbox contract lists hosts; the owner can migrate.
- **No claim that the server is trusted for confidentiality** unless encryption is implemented and verified.
- **No formal proof of the mail protocol.** The design uses signed envelopes and content addressing; a formal protocol proof is future work.

---

## 12. Residuals to carry

| Residual | Status |
|---|---|
| E2EE implementation | Required for server-opaque confidentiality; if deferred, server is trusted for confidentiality and that is declared |
| Metadata leakage | Server sees mailbox address, size, timing; metadata anonymity not claimed |
| Key recovery | Not in MVP; loss of owner key loses the address; recovery is future work |
| Spam without global reputation | Local policy only; no global reputation service |
| Availability | Host-dependent; owner can mirror/self-host |
| Legacy SMTP gateway | Optional, trusted boundary, not E2EE to legacy recipients |
| Transmission authorization gate | The `.av` stack’s outbound label gate is still the missing piece; sending must be an explicit `transmission-authorized` action, not a default |
| Formal protocol proof | Not established; the mail layer is a signed-envelope design, not a verified protocol |

**Bottom line:** sovereign email with `.av` and `prime-server` is a mailbox-contract system: the address is derived from the owner’s key, the mailbox contract names replaceable hosts, messages are signed content-addressed envelopes stored as ciphertext, and receipts prove acceptance and receipt. It does not need SMTP, DNS, or a global provider. It needs the `av-sdk` signing layer, a `prime-server` mailbox/relay module, a canonical mail envelope, encryption for server-opaque confidentiality, and a local policy field for spam. The one security item that remains load-bearing across the stack is the outbound transmission gate: a message must not leave the sender’s boundary without an explicit `transmission-authorized` action.

> **Current-chain verdict: `NOT_EVALUATED`. This is not `Absent`, `Claimed`, `Witnessed`, or `Impassable`.**
