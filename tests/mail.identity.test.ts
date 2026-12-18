import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  keygen,
  signMailboxContract,
  verifyMailboxContract,
  type MailboxSignature,
} from '../src/mail/identity.ts';
import { deriveAddress, verifyAddressBinding } from '../src/mail/address.ts';

function contractTemplate(overrides: Partial<{
  ownerKey: string;
  generation: number;
  hosts: string[];
  encryptionKey: string;
  created: string;
  expires: string;
  sig: MailboxSignature;
  addressOverride?: string;
}> = {}): Record<string, unknown> {
  const ownerKey = overrides.ownerKey ?? keygen().publicKey;
  return {
    av: 'av/mailbox/v1',
    address: overrides.addressOverride ?? deriveAddress(ownerKey, overrides.generation ?? 1),
    owner_key: ownerKey,
    generation: overrides.generation ?? 1,
    hosts: overrides.hosts ?? ['https://mail.example'],
    encryption_key: overrides.encryptionKey ?? 'x25519:abcd',
    policy: { accept: 'allowlist', receipt: 'required' },
    created: overrides.created ?? '2026-12-17T00:00:00Z',
    expires: overrides.expires ?? '2027-12-17T00:00:00Z',
    ...(overrides.sig ? { sig: overrides.sig } : {}),
  };
}

describe('mailbox identity', () => {
  // E1.1 — keygen produces a valid Ed25519 keypair
  it('keygen produces a valid Ed25519 keypair', () => {
    const pair = keygen();
    assert.equal(typeof pair.publicKey, 'string');
    assert.equal(typeof pair.privateKey, 'string');
    assert.ok(pair.publicKey.length > 0);
    assert.ok(pair.privateKey.length > 0);
    // Public key must verify a signature made with the private key
    const contract = contractTemplate({ ownerKey: pair.publicKey });
    const signed = signMailboxContract(contract, pair.privateKey);
    assert.equal(verifyMailboxContract(signed, pair.publicKey), true);
  });

  // E1.2 — sign produces a sig that verifies against owner_key
  it('signMailboxContract produces a signature that verifies against owner_key', () => {
    const pair = keygen();
    const contract = contractTemplate({ ownerKey: pair.publicKey });
    const signed = signMailboxContract(contract, pair.privateKey);
    assert.equal(signed.sig.alg, 'ed25519');
    assert.equal(signed.sig.key, pair.publicKey);
    assert.ok(signed.sig.value.length > 0);
    assert.equal(verifyMailboxContract(signed, pair.publicKey), true);
  });

  // E1.3 — verify passes on signed contract; fails on tampered field / tampered sig
  it('verifyMailboxContract passes on a signed contract', () => {
    const pair = keygen();
    const contract = contractTemplate({ ownerKey: pair.publicKey });
    const signed = signMailboxContract(contract, pair.privateKey);
    assert.equal(verifyMailboxContract(signed), true);
  });

  it('verifyMailboxContract rejects a tampered field (fail-closed)', () => {
    const pair = keygen();
    const signed = signMailboxContract(contractTemplate({ ownerKey: pair.publicKey }), pair.privateKey);
    const tampered = { ...signed, policy: { accept: 'open', receipt: 'optional' } };
    assert.throws(() => verifyMailboxContract(tampered as typeof signed), /signature invalid/);
  });

  it('verifyMailboxContract rejects a tampered sig (fail-closed)', () => {
    const pair = keygen();
    const signed = signMailboxContract(contractTemplate({ ownerKey: pair.publicKey }), pair.privateKey);
    const sigTampered = { ...signed, sig: { ...signed.sig, value: 'AAAA' } };
    assert.throws(() => verifyMailboxContract(sigTampered as typeof signed), /signature invalid/);
  });

  it('verifyMailboxContract rejects a wrong key in sig (fail-closed)', () => {
    const pairA = keygen();
    const pairB = keygen();
    const signed = signMailboxContract(contractTemplate({ ownerKey: pairA.publicKey }), pairA.privateKey);
    // Replace sig.key with pairB's public key but keep pairA's signature.
    const wrongKeySig = { ...signed, sig: { ...signed.sig, key: pairB.publicKey } };
    assert.throws(() => verifyMailboxContract(wrongKeySig as typeof signed), /signature invalid/);
  });

  it('verifyMailboxContract rejects expectedPublicKey mismatch (fail-closed)', () => {
    const pairA = keygen();
    const pairB = keygen();
    const signed = signMailboxContract(contractTemplate({ ownerKey: pairA.publicKey }), pairA.privateKey);
    assert.throws(() => verifyMailboxContract(signed, pairB.publicKey), /signature invalid/);
  });

  it('verifyMailboxContract rejects a missing sig (fail-closed)', () => {
    const { sig, ...noSig } = contractTemplate({ ownerKey: keygen().publicKey });
    assert.throws(() => verifyMailboxContract(noSig as never), /missing or non-ed25519/);
  });

  // E1.4 — address binding: contract whose owner_key and address mismatch fails
  it('rejects address binding mismatch (fail-closed)', () => {
    const pairA = keygen();
    const pairB = keygen();
    // owner_key = pairA, but address derived from pairB — signature made with pairA
    // is valid against pairA, but address binding fails.
    const mismatched = contractTemplate({
      ownerKey: pairA.publicKey,
      addressOverride: deriveAddress(pairB.publicKey, 1),
    });
    const signed = signMailboxContract(mismatched, pairA.privateKey);
    assert.throws(() => verifyMailboxContract(signed), /address binding mismatch/);
  });

  it('verifyAddressBinding returns true for a well-formed contract', () => {
    const pair = keygen();
    const contract = contractTemplate({ ownerKey: pair.publicKey });
    assert.equal(verifyAddressBinding(contract as never), true);
  });

  // E1.5 — domain separation: mailbox-contract signature does not verify as a message signature
  it('domain separation: mailbox signature does not verify over a message envelope', () => {
    const pair = keygen();
    const mailboxContract = contractTemplate({ ownerKey: pair.publicKey });
    const signed = signMailboxContract(mailboxContract, pair.privateKey);

    // Same contract, same key → same signature (Ed25519 deterministic, RFC 8032)
    const unsigned = { ...mailboxContract };
    delete unsigned.sig;
    const reSigned = signMailboxContract(unsigned, pair.privateKey);
    assert.equal(reSigned.sig.value, signed.sig.value);

    // A message envelope with the mailbox signature attached must not verify
    // as a mailbox contract — different `av` type, domain separation applies.
    const envelope = {
      av: 'av/mail/v1',
      from: 'avmail:AAAA',
      to: ['avmail:BBBB'],
      created: '2026-12-17T00:00:00Z',
      expires: '2026-12-18T00:00:00Z',
      subject_ct: 'x',
      body: { alg: 'x25519-aes256gcm', ref: 'sha256:y', size: 1 },
      attachments: [],
      policy: { receipt: 'required' },
      sig: { alg: 'ed25519', key: pair.publicKey, value: signed.sig.value },
    };
    assert.throws(() => verifyMailboxContract(envelope as never, pair.publicKey));
  });

  // E1.6 — deterministic: same key over same canonical bytes → same signature
  it('Ed25519 signing is deterministic for the same unsigned bytes', () => {
    const pair = keygen();
    const contract = contractTemplate({ ownerKey: pair.publicKey });
    const s1 = signMailboxContract(contract, pair.privateKey);
    const s2 = signMailboxContract(contract, pair.privateKey);
    assert.equal(s1.sig.value, s2.sig.value);
  });

  // E1.7 — negative controls each rejected with typed refusal
  it('rejects missing sig with typed refusal', () => {
    const { sig, ...noSig } = contractTemplate({ ownerKey: keygen().publicKey });
    assert.throws(() => verifyMailboxContract(noSig as never), /missing or non-ed25519/);
  });

  it('rejects wrong-key signature with typed refusal', () => {
    const pairA = keygen();
    const pairB = keygen();
    const signed = signMailboxContract(contractTemplate({ ownerKey: pairA.publicKey }), pairA.privateKey);
    const wrongKeySig = { ...signed, sig: { ...signed.sig, key: pairB.publicKey } };
    assert.throws(() => verifyMailboxContract(wrongKeySig as typeof signed), /signature invalid/);
  });

  it('rejects address mismatch with typed refusal', () => {
    const pairA = keygen();
    const pairB = keygen();
    const mismatched = contractTemplate({
      ownerKey: pairA.publicKey,
      addressOverride: deriveAddress(pairB.publicKey, 1),
    });
    const signed = signMailboxContract(mismatched, pairA.privateKey);
    assert.throws(() => verifyMailboxContract(signed), /address binding mismatch/);
  });
});
