# Sovereign `.av` Email — Phased Development Plan

**Status:** Plan only. Not execution evidence, not governance approval, not a crossing record.
**Date:** 2026-12-17
**Depends on:** `av-sdk` receipt layer (sign/verify/pinned keys), prime-server service layer, S5 tensor headers + transmission labels (S5.7/S5.8), the receipt-layer MVP, the `.av` contract format, the S0 audit pattern.
**Closes (when executed):** the sovereign-mesh mail gap — `name@av` identity, signed encrypted envelopes, receipts, local policy, PWA client.
**Does not touch:** the chain verdict, the intent layer (stays human), G1 (`NOT_ESTABLISHED`).
**Framework alignment:** NIST SSDF (SP 800-218), SLSA, in-toto Statement v1, Sigstore/Rekor (optional — the stack uses Ed25519/ML-DSA-87), Reproducible Builds, OpenSSF Scorecard.

---

## Cross-cutting invariants

1. **Every claim is tested or declared.** Acceptance criteria are binary. Residuals are named per phase.
2. **The name never says more than the artifact.** A phase's title reflects what's established, not what's intended.
3. **The mailbox contract is the authority; the registry is convenience.** Resolution can lose the registry without losing verification.
4. **The intent layer stays human.** Authorization is a governance fact, not a computation. `NOT_EVALUATED` is preserved.
5. **The pairing hash is a receipt, not a password.** `pairing_hash = fingerprint(K)`; registration proves possession of K by challenge-response, never by typing the hash.
6. **2FA is a UI gate, not proof.** Challenge-response proves possession; 2FA/TOTP proves presence; the two are orthogonal.
7. **Hardware attestation is a declared vendor dependency.** TOFU is the fallback. PUF/enclave is the upgrade.
8. **No SMTP, no DNS root, no public internet.** Closed mesh by design. `.av` is resolved by prime-server, not by ICANN.
9. **The transmission label is the data classification.** `accessible` / `processing-authorized` / `transmission-authorized`; sending is an explicit transmission action.
10. **The chain verdict is preserved.** `NOT_EVALUATED` — not `Absent`, not `Claimed`, not `Witnessed`, not `Impassable`.

---

## The identity chain (the core loop)

```
install → keypair K (ideally hardware-bound)
       → pairing_hash = fingerprint(K)         ← the receipt
       → email.av registry (challenge-response)
       → name chosen → binding(name, pairing_hash) signed
       → access_token = the signed binding (not a password)
       → mailbox contract signed by K published
       → address = name@av resolves via registry → signed mailbox contract
```

The registry serves the signed mailbox contract; the contract is the authority. The pairing hash is a receipt because it derives from K; the access token is a signed binding, not a hash of public values.

---

## Phase matrix

| Phase | Target | Scope | Governing pattern | Status |
|---|---|---|---|---|
| **E0** | `v0.1.0-e0` | Spec: contracts, canonical mail form, name shape, resolver rule | S0 contract pattern | Not started |
| **E1** | `v0.2.0-e1` | Identity: keygen, pairing receipt, mailbox contract | av-sdk receipt layer | Not started |
| **E2** | `v0.3.0-e2` | Registry + binding: email.av, challenge-response, access token | S2 attestation pattern | Not started |
| **E3** | `v0.4.0-e3` | Resolution: address book, registry lookup, TOFU pinning | S4 tree-hash pinning | Not started |
| **E4** | `v0.5.0-e4` | Message layer: envelope, signing, content-addressed id, blob store | S2 build attestation | Not started |
| **E5** | `v0.6.0-e5` | Delivery: relay, inbox, server receipt, recipient receipt | S2/S3 two-audit | Not started |
| **E6** | `v0.7.0-e6` | Confidentiality: content-key encryption, per-recipient wrap | S3 determinism | Not started |
| **E7** | `v0.8.0-e7` | Policy: allowlist membership, rejection receipts, negative controls | S5.5/S5.6 negative controls | Not started |
| **E8** | `v0.9.0-e8` | Client: PWA, install from registration page, address book | T1 minimal activation | Not started |
| **E9** | `v1.0.0-e9` | Lifecycle: tombstone, reset, key rotation, migration | S6 restructure pattern | Not started |
| **E10** | `v1.1.0-e10` | Hardware upgrade: PUF/enclave key, attestation, passkey UX | modified-kernel witness pattern | Not started |
| **E11** | `v1.2.0-e11` | Data-flow: transmission label, egress gate | S5.7/S5.8 transmission labels | Not started |
| **E12** | `v1.3.0-e12` | Scale: multi-host, peer lookup, replication | S7 residual register | Not started |

The MVP is **E0–E2 + E4–E5** — `name@av` live, one signed message delivered, one receipt verified. Everything after is scale.

---

## Phase E0 — Specification

**Goal:** Before code, the contracts and canonical forms are specified. All subsequent phases implement against them.

**Deliverables:**
- **`av/mailbox/v1` contract** — address, owner_key, generation, hosts[], encryption_key, policy{}, created, expires, prev, sig
- **`av/mail/v1` contract** — from, to[], thread, created, expires, subject_ct, body{alg,ref,size}, attachments[], policy{}, sig
- **`av/mail-receipt/v1` contract** — message_id, recipient, received_at, sig
- **`av/mail-policy/v1` contract** — accept policy (allowlist/request/stamp/open)
- **Canonical mail form** — a declared canonicalization for envelopes (compact, string-only, sorted keys, no floats) distinct from `compute_digest` (RFC 8785) and from the SDK's pretty-printed form; field-reference audit per contract
- **Name shape decision** — self-certifying `base32(sha256(pubkey))@av` vs. nickname+key-binding `name@av` vs. hybrid `name.4f3a@av`; declared with rationale
- **Resolver rule** — `.av` is the only resolvable prefix; prime-server is the resolver
- **Replay/freshness rule** — created/expires fields, nonce, epoch; what makes a message fresh
- **Version and compatibility policy** — contract schema versions; migration rules

**Acceptance criteria (binary):**
- **E0.1** — All four contracts validate as JSON; each has a field-reference audit
- **E0.2** — Canonical mail form has its own field-reference audit; two encodings of the same logical envelope produce identical bytes
- **E0.3** — Name shape chosen and recorded; resolver rule enforced by a test (non-`.av` prefix rejected)
- **E0.4** — Replay rule stated; a replayed envelope is rejected in a test
- **E0.5** — Version policy recorded with a compatibility matrix
- **E0.6** — No floats in the mail canonical form; string-only or explicitly-typed fields; astral-plane keys are the declared NFC residual (same as SDK)

**Residuals:** the canonical mail form is a new profile — its relationship to `compute_digest` is "different form, different object" (declared); the name shape is a design decision, not a proof; the resolver rule is enforced by prime-server, not by a global root.

**Does not establish:** that the contracts are complete for all mail semantics; that the canonical form is RFC-conformant beyond the declared field audit; that the mesh is federated.

---

## Phase E1 — Identity and pairing receipt

**Goal:** A user can install prime-server, generate a keypair, obtain a pairing receipt, and create a signed mailbox contract.

**Deliverables:**
- `prime-server install` → generates `K` (Ed25519 initially; hardware-bound in E10), stores key, prints `pairing_hash = fingerprint(K)` as a receipt (content-addressed, verifiable)
- `mailbox create --name <desired> --host <url>` → creates a signed `av/mailbox/v1` contract, signed by `K`
- Key storage: local file with declared permissions; key never transmitted; public half published in the mailbox contract
- `mailbox verify <contract>` → verifies the signature and the address derivation (when self-certifying) or the binding (when registry-backed)

**Acceptance criteria (binary):**
- **E1.1** — Install produces a keypair; `pairing_hash` is `fingerprint(K_pub)`, verifiable against K
- **E1.2** — `pairing_hash` is displayed as an `AvReceipt`-style content-addressed record; a test verifies `verify_receipt` on it
- **E1.3** — A mailbox contract is created and signed; `mailbox verify` passes; a tampered contract fails
- **E1.4** — Address derivation: `name@av` with the chosen name shape — a test confirms the address encodes the key (self-certifying) or binds to it (registry-backed)
- **E1.5** — Key not transmitted: a test confirms the private key never leaves the local store on install, contract create, or verify
- **E1.6** — Negative control: a mailbox contract signed by the wrong key fails `mailbox verify`

**Residuals:** software key storage is weaker than hardware (declared; E10 upgrades); the pairing hash is a public fingerprint — anyone who sees it knows the key, not the secret.

**Does not establish:** hardware-rooted key; registration binding; that the address is live (E2).

---

## Phase E2 — Registry and binding (the email.av service)

**Goal:** `email.av` hosts the name↔pairing-hash registry; registration is challenge-response (proves possession of K); the access token is a signed binding.

**Deliverables:**
- **Registry service** (hosted on prime-server at a declared URL, e.g. `email.av`):
  - `POST /register/challenge` → returns a nonce
  - `POST /register` → verifies nonce signature with `K_pub`, binds name, returns signed binding
  - `GET /registry/{name}` → returns signed binding + signed mailbox contract
  - `POST /tombstone` → signed tombstone record (E9)
  - `POST /reset` → signed reset record (E9)
- **Binding record** — `{name, pairing_hash, k_pub, mailbox_contract_ref, registry_sig}`
- **Access token** — the signed binding itself (not a hash of public values); the token carries the registry's signature
- **CLI** `email.av register <name> <pairing_hash> [--name-shape …]` → challenge-response flow, stores signed binding

**Acceptance criteria (binary):**
- **E2.1** — Challenge-response flow: registry issues nonce; client signs with K; registry verifies before binding; a test confirms an unsigned or wrong-key registration is rejected
- **E2.2** — Binding record is signed by the registry; a verifier can check the binding against the registry's declared public key
- **E2.3** — Access token is the signed binding; a test confirms an arbitrary hash of `(pairing_hash || name)` cannot substitute for the token
- **E2.4** — `GET /registry/{name}` returns the signed binding and signed mailbox contract; a test confirms both verify
- **E2.5** — Negative controls: registration with a replayed nonce rejected; registration with a mismatched k_pub rejected; registration that tries to bind a name already taken rejected
- **E2.6** — Registry public key is pinned in a `registry.json` (or equivalent) with the pin procedure documented

**Residuals:** the registry is the declared centralization (email.av on the user's PC) — mitigation is the signed mailbox contract as authority and address-book caching (E3); the registry can refuse service but cannot forge K's binding; TOFU is the first-contact trust; key loss/reset semantics are E9.

**Does not establish:** that the registry is decentralized (it's not — declared); that the binding is globally resolvable (closed mesh only); that the registry can recover a lost key (E9).

---

## Phase E3 — Resolution and address book

**Goal:** A sender can resolve `name@av` to a signed mailbox contract, and cache it so registry outage doesn't break verification.

**Deliverables:**
- Resolution order: **address book → registry → peer lookup (E12)**
- Address book entry = signed mailbox contract + pin (first-seen key) — TOFU
- `mailbox resolve <name@av>` → tries local address book, then registry; returns the verified contract or a typed residual
- `mailbox pin <name@av>` → stores the key (or contract) as the first-seen; a subsequent contract with a different key is a **warning/finding**, not a silent replace
- Peer lookup: `prime-server` can ask known peers for a contract by address (E12 provides the mesh)

**Acceptance criteria (binary):**
- **E3.1** — Resolve from address book returns a verified contract without registry access; a test confirms
- **E3.2** — Resolve from registry verifies the registry signature and the mailbox contract signature; both must pass
- **E3.3** — TOFU: first resolution pins the key; a later resolution with a different key triggers a finding (not silent replace)
- **E3.4** — Negative control: a contract with a mismatched signature fails resolution
- **E3.5** — Registry outage: resolution falls back to address book; a test simulates registry-down
- **E3.6** — `mailbox pin` records the pin; a test confirms pin survives registry change

**Residuals:** TOFU is first-use trust — a malicious registry at first contact can serve a wrong contract (this is the classic PKI first-use problem; declared); address book is the authority once pinned.

**Does not establish:** federation beyond known peers; that the registry is honest; that the pin is globally consistent.

---

## Phase E4 — Message layer

**Goal:** A signed envelope with a content-addressed message id, encrypted blobs, and a verified canonical form.

**Deliverables:**
- `av/mail/v1` envelope signing: canonical mail form (E0) → `sign(K_sender)` → message id = `sha256(canonical unsigned envelope)`
- Encrypted body/attachments stored as content-addressed blobs: `blobs/<sha256>`; `body.ref` and `attachments[].ref` point to them
- Threading: `thread` field = parent message id; a thread is a DAG of content-addressed messages
- `mail compose` → sign → store locally → submit (E5)
- `mail verify <envelope>` → verify signature, id match, expiry, replay rule

**Acceptance criteria (binary):**
- **E4.1** — Envelope signing: message id = sha256 of canonical unsigned envelope; a test confirms byte-identical canonicalization for the same logical envelope
- **E4.2** — Message id matches content; a tampered field changes the id
- **E4.3** — Signature verifies against `K_sender`; a tampered signature or wrong key fails
- **E4.4** — Replay rule: an expired or replayed envelope (same id, same nonce) is rejected
- **E4.5** — Blob refs: a test confirms `body.ref` and `attachments[].ref` resolve to content-addressed ciphertext bytes
- **E4.6** — Negative control: an envelope with a forged signature or altered field fails verification

**Residuals:** the canonical form is a declared profile, not RFC 8785; the message id is a hash of the envelope — confidentiality is E6; integrity is the signature, not the hash alone.

**Does not establish:** that the recipient can decrypt (E6); that the server accepts (E5).

---

## Phase E5 — Delivery (relay, inbox, receipts)

**Goal:** A sender's prime-server relays an envelope to the recipient's host; the recipient pulls and issues a receipt.

**Deliverables:**
- **Relay endpoint** `POST /avmail/relay` — verifies sender signature, recipient mailbox contract, and local policy (E7); stores ciphertext; issues **server delivery receipt**
- **Inbox endpoint** `GET /avmail/inbox/{address}` — owner-authenticated (signed challenge); returns envelopes since a cursor; dedupes by message id
- **Message fetch** `GET /avmail/message/{id}` — returns stored envelope by content id
- **Server delivery receipt** — `{message_id, host, accepted_at, host_sig}` (host says "accepted," not "read")
- **Recipient receipt** — `POST /avmail/receipt` → `{message_id, recipient, received_at, recipient_sig}` (recipient says "verified and decrypted")
- **Sender verification** — `mail receipt-verify <receipt>` → verifies recipient signature against pinned key
- **Store-and-forward**: if recipient host unreachable, sender host queues until expiry

**Acceptance criteria (binary):**
- **E5.1** — Relay validates sender sig + recipient contract + policy; a test confirms an invalid sig or missing contract is rejected
- **E5.2** — Inbox requires owner authentication (signed challenge); unauthenticated request rejected
- **E5.3** — Server delivery receipt is signed by the host; a test confirms `host_sig` verifies
- **E5.4** — Recipient receipt is signed by the recipient; a test confirms sender-side verification passes
- **E5.5** — Dedup by message id: a duplicate submission returns the same id, does not re-store
- **E5.6** — Store-and-forward: a test with recipient host down queues the envelope; on host return, delivery proceeds
- **E5.7** — Server delivery receipt ≠ recipient receipt: a test confirms the two are distinguished (no overclaim of read)

**Residuals:** the host is trusted for availability (declared); the server sees routing metadata (recipient, size, timing) — declared; encryption is E6.

**Does not establish:** confidentiality (E6); that the recipient has read the message (that's a later optional receipt); that the host is honest about storage.

---

## Phase E6 — Confidentiality (encryption)

**Goal:** The body and attachments are encrypted so the host (and relay) store ciphertext only.

**Deliverables:**
- Content-key encryption: `body` → random content key `ck` → `AES-256-GCM` (or XChaCha20-Poly1305) → ciphertext → `blobs/<sha256>`
- Key wrap: `ck` wrapped to each recipient's `encryption_key` (X25519 + HKDF + AEAD, or sealed-box construction)
- Envelope carries `body.alg` and the wrapped key per recipient; `body.ref` is the ciphertext blob
- `mail compose --encrypt` → produces the encrypted form; `mail decrypt` → unwraps `ck` with recipient's private encryption key, decrypts body
- Server-side: no decryption path; a test confirms the host cannot read plaintext

**Acceptance criteria (binary):**
- **E6.1** — Round-trip: encrypt with recipient's public encryption key; recipient decrypts with private key; plaintext matches
- **E6.2** — Wrong recipient cannot decrypt: a test confirms an unrelated key fails decryption
- **E6.3** — Host cannot decrypt: a test confirms the stored envelope contains no plaintext of body/subject
- **E6.4** — Content key is not transmitted in the clear (wrapped per recipient)
- **E6.5** — Tampered ciphertext fails AEAD decryption
- **E6.6** — Multi-recipient: one message encrypted to two recipients; each decrypts; a test confirms

**Residuals:** encryption profile is declared (the specific AEAD/KEM choice); key recovery for lost encryption key is not in MVP (declared); metadata remains visible to the host.

**Does not establish:** that the host isn't logging metadata; that the encryption is formally verified; that forward secrecy is provided.

---

## Phase E7 — Policy (allowlist membership)

**Goal:** The closed-mesh admission policy is enforced at relay: membership is the allowlist.

**Deliverables:**
- `av/mail-policy/v1` on the mailbox contract — `accept: "allowlist"` (default), `request`, `stamp`, `open`
- Membership list: signed mailbox contracts of admitted senders (the address book is the list)
- Relay enforces: a message from a non-member is rejected with a typed residual (`MAIL_NOT_ADMITTED`); an optional **rejection receipt** is issued (no backscatter to the sender unless the policy allows)
- `policy add <sender-contract>` → adds to the allowlist
- Negative controls: non-member rejected; member admitted; rejection receipt (if enabled) is signed

**Acceptance criteria (binary):**
- **E7.1** — Default policy is `allowlist`; a message from a non-member is rejected with a typed residual
- **E7.2** — A member's message is admitted; a test confirms
- **E7.3** — Rejection is recorded; no backscatter by default (a test confirms the sender does not receive a bounce unless policy allows)
- **E7.4** — `request` policy: sender must submit a signed introduction; owner approves; a test exercises approval flow
- **E7.5** — Negative control: policy bypass (e.g., malformed contract) is rejected

**Residuals:** no global reputation; local policy only (declared); membership is a signed list, not a global directory; `stamp` policy is specified but may be unimplemented in MVP.

**Does not establish:** that the allowlist is globally trustworthy (it's the recipient's choice); that spam is eliminated for `open` policy.

---

## Phase E8 — Client (PWA)

**Goal:** A human can install the client from the registration page, send, receive, verify, and decrypt in the browser.

**Deliverables:**
- **Registration page** — served by the registry (email.av): shows the pairing-receipt flow, the name selection, the binding confirmation, and the PWA install
- **PWA** — service worker, manifest, offline shell; store the owner key in browser storage (declared weaker than hardware; E10 upgrades)
- **Screens** — Inbox (list, verify, decrypt), Compose (encrypt, sign, submit), Address Book (signed contracts, pinned keys), Policy (allowlist), Receipts (sender-side verify)
- **Install flow** — from the registration page; the PWA is installed after registration succeeds (the user has a live `name@av` and a bound key)
- **Browser key storage** — declared limitation; passkey-wrapped unlock is E10

**Acceptance criteria (binary):**
- **E8.1** — PWA installs from the registration page; manifest + service worker valid
- **E8.2** — Compose → encrypt → sign → submit completes; a test confirms the message appears in the recipient's inbox
- **E8.3** — Inbox → verify → decrypt completes; the plaintext matches the sender's original
- **E8.4** — Address book displays signed contracts; pinned keys are visible; a contract with a mismatched signature is flagged
- **E8.5** — Policy editor: add a sender to the allowlist; a test confirms the relay admits subsequent mail from that sender
- **E8.6** — Offline shell: the PWA loads without network (service worker caches); sending requires connectivity
- **E8.7** — Negative control: tampered envelope or tampered receipt is rejected in the UI

**Residuals:** browser key storage is weaker than hardware; the PWA is the UX, not the proof; no native mobile client in MVP.

**Does not establish:** that the client is secure against a compromised browser; that the key is not extractable; that mobile works.

---

## Phase E9 — Lifecycle (tombstone, reset, key rotation, migration)

**Goal:** The mailbox can be retired, recovered, or moved without losing the identity chain.

**Deliverables:**
- **Tombstone** — signed record (`tombstone(name, pairing_hash, reason, sig)`) by the owner key (or the registry per the declared who-signs rule); resolution returns "tombstoned"; new mail to the name is rejected with `MAIL_TOMBSTONED`
- **Reset pairing** — recovery path: old key signs a `reset(name, new_pairing_hash)` (self-sovereign) **or** the registry signs on the owner's request (custodial — declared). Decide which; the record carries the old binding and the new one
- **Key rotation** — new generation `K'`; new mailbox contract with `prev` pointing to the old one; old messages remain content-addressed and verifiable with the old key
- **Migration** — new mailbox contract lists new hosts; old host's retention declared; owner mirrors if needed

**Acceptance criteria (binary):**
- **E9.1** — Tombstone: signed record; resolution returns tombstoned; new mail rejected; a test confirms
- **E9.2** — Reset: the chosen who-signs rule is enforced; a test confirms a reset without the required signature is rejected
- **E9.3** — Key rotation: new generation address; `prev` pointer verifies; old messages still verify with the old key
- **E9.4** — Migration: mailbox contract with new hosts resolves; messages fetchable by id from old host until retention expires; a test confirms
- **E9.5** — Negative control: a tombstone signed by the wrong key (or a reset with no required signature) is rejected

**Residuals:** the who-signs rule for reset is a **decision** — self-sovereign (old key) or custodial (registry); declared; key loss is permanent if self-sovereign; recovery if custodial is a declared trust point.

**Does not establish:** that the registry cannot be coerced; that key recovery is possible without the old key (unless custodial); that old hosts are honest.

---

## Phase E10 — Hardware upgrade (PUF/enclave, attestation, passkey UX)

**Goal:** The key is hardware-bound and non-extractable; the UX is passkey-gated; 2FA is an optional human confirmation.

**Deliverables:**
- **Hardware-bound key** — key generated inside an enclave/PUF/HSM; `pairing_hash = fingerprint(K_pub)` where K never leaves the hardware
- **Vendor attestation** — the registration challenge is signed inside the hardware; the registry verifies the signature **and** the vendor attestation (enclave certificate chain to the vendor root CA); TOFU fallback when attestation is unavailable
- **Passkey UX** — the mesh key is wrapped by / derived from a WebAuthn credential; the user unlocks with biometric/PIN; the signing step is passkey-gated
- **2FA as UI gate** — TOTP/HOTP may gate the human confirmation at registration (presence), never as a substitute for the signature (possession)
- **Recovery blob** — the enclave-key recovery data persisted for post-loss recovery (the IETF agent-identity pattern)

**Acceptance criteria (binary):**
- **E10.1** — Key generated in hardware; a test confirms the private key is not extractable (simulated or on-device)
- **E10.2** — Challenge signed in hardware; registry verifies signature + attestation; a test confirms an attestation failure is a finding, not a silent pass
- **E10.3** — TOFU fallback: when attestation is unavailable, the registration proceeds with a declared TOFU residual
- **E10.4** — Passkey unlock: signing requires the passkey; a test confirms the signing path is gated
- **E10.5** — 2FA is labeled as UI confirmation; a test confirms 2FA does not substitute for the signature (a TOTP-only registration is rejected)
- **E10.6** — Recovery blob is present; the recovery procedure is documented

**Residuals:** vendor attestation is a declared third-party root; TOFU is the fallback; passkey bound to K means losing the passkey may mean losing K unless recovery blob exists.

**Does not establish:** that the vendor root is honest; that the PUF is tamper-resistant against physical attacks; that 2FA adds cryptographic strength (it adds presence).

---

## Phase E11 — Data-flow (transmission label, egress gate)

**Goal:** The outbound transmission gate is enforced — sending is an explicit `transmission-authorized` action, not a default.

**Deliverables:**
- **Transmission label** on message objects (extends the S5.7/S5.8 label pattern): `transmission=processing` (do not send) / `transmission-authorized` (may send)
- **Egress gate** at the relay boundary: before a message leaves the sender's host, check the label; `processing` → refuse with typed residual (`TRANSMISSION_NOT_AUTHORIZED`); `transmission-authorized` → proceed
- **Declassify** — an explicit, recorded action (`--declassify-transmission=<reason>`) — the label is lowered only by an act, not by default
- **Receipt records the flow decision** — the envelope/relay receipt carries the label and the gate decision
- **Negative control** — a `processing`-labeled message is refused at egress; a `transmission-authorized` message passes

**Acceptance criteria (binary):**
- **E11.1** — Transmission label field exists on the message object; a test confirms it's one of the two values
- **E11.2** — Egress gate at relay; a `processing` message is refused with a typed residual
- **E11.3** — Declassify is explicit and recorded; a test confirms the default is not declassify
- **E11.4** — Receipt carries the flow decision; a verifier can see "this message was transmitted because the label permitted it"
- **E11.5** — Negative control: `processing` message refused; `transmission-authorized` passes

**Residuals:** the label is a declaration; the gate enforces the declaration, not the correctness of the classification; the gate is the boundary at the relay — the MCP-boundary gate (earlier thread) is a separate, still-open item.

**Does not establish:** that the label is always correct; that a compromised sender can't label `transmission-authorized` fraudulently (that's the intent layer, human).

---

## Phase E12 — Scale (multi-host, peer lookup, replication)

**Goal:** Mailboxes can be hosted on multiple prime-servers; resolution can proceed via peers; the mesh survives a host outage.

**Deliverables:**
- **Multi-host mailbox contract** — `hosts: [h1, h2]`; sender may submit to any; recipient may pull from any
- **Peer lookup** — a sender's prime-server asks known peers for a mailbox contract by address; peer responses are signed mailbox contracts (verified)
- **Replication** — envelopes are content-addressed; peers can mirror blobs; a missing host's blobs can be fetched from a mirror
- **Host outage** — a test with one host down; resolution falls to the other; delivery proceeds
- **Replica trust** — a replica is a host that has the content; it verifies the signature before serving

**Acceptance criteria (binary):**
- **E12.1** — Multi-host: sender submits to h1; recipient pulls from h2; both verify
- **E12.2** — Peer lookup returns a signed mailbox contract; a peer that returns a mismatched contract is rejected
- **E12.3** — Host outage: resolution falls back; delivery proceeds; a test simulates the outage
- **E12.4** — Replication: a blob from a mirror verifies by content address; a tampered mirror response is rejected
- **E12.5** — Negative control: a peer serving a contract with a mismatched key is rejected

**Residuals:** peers are not globally trustworthy (each contract verifies independently); replication is opt-in; the mesh has no global availability guarantee.

**Does not establish:** that any host is honest; that the mesh is globally consistent; that metadata isn't seen by all hosts.

---

## Frameworks mapping (industry best practices)

| Framework | Where it applies | Phase |
|---|---|---|
| **NIST SSDF (SP 800-218)** | Prepare/Protect/Produce/Respond across the plan; threat model in E0; signing in E1/E2; verify in E4/E5; policy in E7 | E0–E12 |
| **SLSA** | Build provenance for prime-server; attestation of the mesh build | E5 |
| **in-toto Statement v1** | The registration binding, the mailbox contract, the receipts — all as attestations | E2, E4, E5 |
| **Sigstore / Rekor** (optional) | Transparency log for the registry bindings (the stack prefers Ed25519/ML-DSA-87; the log is optional) | E2 |
| **Reproducible Builds** | The prime-server build is reproducible; envelope canonicalization is deterministic | E0, E4 |
| **OpenSSF Scorecard** | Repo hygiene for the prime-server project | E0, E12 |
| **TOFU / first-use PKI** | Address-book pinning on first contact | E3 |
| **IETF influence-based authorization** | The transmission label + egress gate | E11 |
| **Hardware-rooted attestation** | PUF/enclave key + vendor attestation | E10 |

---

## Residual register (the honest boundary across all phases)

| Residual | What it is | Phase |
|---|---|---|
| **Canonical mail form is a declared profile** | Not RFC 8785; its own field audit; floats excluded; NFC unaddressed | E0 |
| **Registry is declared centralization** | email.av on the user's PC; signed mailbox contracts are authority; address-book caching is the mitigation | E2, E3 |
| **TOFU first-contact trust** | A malicious registry at first contact can serve a wrong contract | E3 |
| **Software key storage is weaker than hardware** | Browser/local key is extractable in principle; E10 upgrades | E1, E8 |
| **Metadata leakage** | The host sees recipient, size, timing; metadata anonymity not claimed | E5, E6 |
| **No formal protocol proof** | Signed envelopes + content addressing are the integrity story; a formal proof is future | all |
| **Key recovery** | Depends on the who-signs rule for reset — self-sovereign (old key) or custodial (registry); declared | E9 |
| **Who signs reset** | A decision — old key (self-sovereign) or registry (custodial); declared | E9 |
| **Hardware attestation is a vendor dependency** | Root CA is third-party; TOFU fallback | E10 |
| **2FA proves presence, not possession** | UI gate only; never a substitute for the signature | E10 |
| **Transmission label is a declaration** | The gate enforces the declaration; the intent layer is human | E11 |
| **Gate is at the relay, not the MCP boundary** | The MCP-boundary gate from the earlier thread is separate and still open | E11 |
| **No global reputation / no SMTP** | Closed mesh only; declared | all |
| **Availability is host-dependent** | Owner can mirror or self-host | E5, E12 |
| **Canonicalization NFC** | Not normalized; non-NFC vs NFC of the same visual key produces different bytes | E0 (same as SDK) |

---

## What this plan does not establish

- **That the mesh is globally reachable.** Closed mesh only; `name@av` resolves inside the mesh. SMTP gateway is deliberately dropped.
- **That the registry is decentralized.** It is the declared centralization; the mailbox contract is the authority.
- **That keys are hardware-bound by default.** E10 is the upgrade; E1/E8 use software storage.
- **That the protocol is formally verified.** Signed envelopes + content addressing are the integrity story; a formal protocol proof is future.
- **That the chain verdict advances.** It doesn't. `NOT_EVALUATED` is preserved; the plan is a design, not an authorization.

---

## Preserved line

> **Current-chain verdict: `NOT_EVALUATED`. This is not `Absent`, `Claimed`, `Witnessed`, or `Impassable`.**

The verdict is unchanged because the mail system is a new package in the mesh, not an authorization event. The plan's smallest complete thing is E0–E2 + E4–E5: `name@av` live, one signed message delivered, one receipt verified. The rest is scale — each phase with its own residual declared, none claiming more than its artifacts establish.
