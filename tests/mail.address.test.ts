import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  deriveAddress,
  buildMailboxContract,
  verifyAddressBinding,
} from '../src/mail/address.ts';
import { validateMailboxContract } from '../src/mail/schemas.ts';

describe('mailbox address derivation', () => {
  const ownerKey = 'ed25519:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

  it('derives a deterministic address with avmail: prefix', () => {
    const a1 = deriveAddress(ownerKey, 1);
    const a2 = deriveAddress(ownerKey, 1);
    assert.equal(a1, a2);
    assert.equal(a1.startsWith('avmail:'), true);
  });

  it('different generation produces a different address', () => {
    assert.notEqual(deriveAddress(ownerKey, 1), deriveAddress(ownerKey, 2));
  });

  it('different owner key produces a different address', () => {
    assert.notEqual(deriveAddress(ownerKey, 1), deriveAddress('ed25519:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 1));
  });

  it('rejects empty owner key (fail-closed)', () => {
    assert.throws(() => deriveAddress('', 1), /owner_public_key/);
  });

  it('rejects generation 0 (fail-closed)', () => {
    assert.throws(() => deriveAddress(ownerKey, 0), /generation/);
  });

  it('rejects non-integer generation (fail-closed)', () => {
    assert.throws(() => deriveAddress(ownerKey, 1.5), /generation/);
  });

  it('base32 output is lowercase and padded', () => {
    const addr = deriveAddress(ownerKey, 1);
    const suffix = addr.slice('avmail:'.length);
    assert.equal(suffix, suffix.toLowerCase());
    assert.equal(suffix.length % 8, 0);
  });

  it('buildMailboxContract validates and binds address', () => {
    const contract = buildMailboxContract({
      ownerKey,
      generation: 1,
      hosts: ['https://mail.example'],
      encryptionKey: 'x25519:abcd',
      policy: { accept: 'allowlist', receipt: 'required' },
      created: '2026-12-17T00:00:00Z',
      expires: '2027-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'somesig' },
    });
    assert.equal(contract.address, deriveAddress(ownerKey, 1));
    assert.equal(contract.av, 'av/mailbox/v1');
    assert.equal(verifyAddressBinding(contract), true);
  });

  it('buildMailboxContract rejects an invalid contract (fail-closed)', () => {
    assert.throws(() => buildMailboxContract({
      ownerKey,
      generation: 1,
      hosts: [],
      encryptionKey: 'x25519:abcd',
      policy: { accept: 'allowlist', receipt: 'required' },
      created: '2026-12-17T00:00:00Z',
      expires: '2027-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'somesig' },
    }), /hosts/);
  });

  it('verifyAddressBinding returns false for a tampered address', () => {
    const contract = buildMailboxContract({
      ownerKey,
      generation: 1,
      hosts: ['https://mail.example'],
      encryptionKey: 'x25519:abcd',
      policy: { accept: 'allowlist', receipt: 'required' },
      created: '2026-12-17T00:00:00Z',
      expires: '2027-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'somesig' },
    });
    contract.address = 'avmail:tampered';
    assert.equal(verifyAddressBinding(contract), false);
  });

  it('validateMailboxContract rejects unknown fields (strict)', () => {
    assert.throws(() => validateMailboxContract({
      av: 'av/mailbox/v1',
      address: 'avmail:x',
      owner_key: ownerKey,
      generation: 1,
      hosts: ['https://mail.example'],
      encryption_key: 'x25519:abcd',
      policy: { accept: 'allowlist', receipt: 'required' },
      created: '2026-12-17T00:00:00Z',
      expires: '2027-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'somesig' },
      bogus: true,
    }), /unknown field/);
  });
});
