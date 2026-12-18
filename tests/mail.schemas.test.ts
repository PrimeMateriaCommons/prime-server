import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  validateMailboxContract,
  validateMailEnvelope,
  validateMailReceipt,
  validateMailDeliveryReceipt,
  validateMailPolicy,
} from '../src/mail/schemas.ts';

const ownerKey = 'ed25519:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const validMailbox = {
  av: 'av/mailbox/v1',
  address: 'avmail:test',
  owner_key: ownerKey,
  generation: 1,
  hosts: ['https://mail.example'],
  encryption_key: 'x25519:abcd',
  policy: { accept: 'allowlist', receipt: 'required' },
  created: '2026-12-17T00:00:00Z',
  expires: '2027-12-17T00:00:00Z',
  sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
};

const validEnvelope = {
  av: 'av/mail/v1',
  from: 'avmail:AAAA',
  to: ['avmail:BBBB'],
  created: '2026-12-17T00:00:00Z',
  expires: '2026-12-18T00:00:00Z',
  subject_ct: 'base64subject',
  body: { alg: 'x25519-aes256gcm', ref: 'sha256:deadbeef', size: 100 },
  attachments: [
    { name_ct: 'base64name', ref: 'sha256:cafe', size: 50, media_type: 'text/plain' },
  ],
  policy: { receipt: 'required' },
  sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
};

describe('mail contract schemas', () => {
  it('validates a well-formed mailbox contract', () => {
    const c = validateMailboxContract(validMailbox);
    assert.equal(c.av, 'av/mailbox/v1');
    assert.equal(c.generation, 1);
  });

  it('rejects mailbox contract with unknown field (strict)', () => {
    assert.throws(() => validateMailboxContract({ ...validMailbox, bogus: true }), /unknown field/);
  });

  it('rejects mailbox contract with missing required field', () => {
    const { av: _a, ...rest } = validMailbox;
    assert.throws(() => validateMailboxContract(rest), /missing required field 'av'/);
  });

  it('rejects mailbox contract with non-integer generation', () => {
    assert.throws(() => validateMailboxContract({ ...validMailbox, generation: 1.5 }), /expected integer/);
  });

  it('rejects mailbox contract with empty hosts', () => {
    assert.throws(() => validateMailboxContract({ ...validMailbox, hosts: [] }), /expected non-empty/);
  });

  it('validates a well-formed mail envelope', () => {
    const e = validateMailEnvelope(validEnvelope);
    assert.equal(e.av, 'av/mail/v1');
    assert.equal(e.to.length, 1);
  });

  it('rejects envelope with unknown field', () => {
    assert.throws(() => validateMailEnvelope({ ...validEnvelope, bogus: true }), /unknown field/);
  });

  it('rejects envelope with float body size', () => {
    assert.throws(() => validateMailEnvelope({ ...validEnvelope, body: { ...validEnvelope.body, size: 1.5 } }), /expected integer/);
  });

  it('rejects envelope with empty to list', () => {
    assert.throws(() => validateMailEnvelope({ ...validEnvelope, to: [] }), /expected non-empty/);
  });

  it('validates a well-formed recipient receipt', () => {
    const r = validateMailReceipt({
      av: 'av/mail-receipt/v1',
      message: 'sha256:abc',
      recipient: 'avmail:BBBB',
      received_at: '2026-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
    });
    assert.equal(r.av, 'av/mail-receipt/v1');
  });

  it('validates a well-formed delivery receipt', () => {
    const r = validateMailDeliveryReceipt({
      av: 'av/mail-delivery-receipt/v1',
      message: 'sha256:abc',
      recipient: 'avmail:BBBB',
      received_at: '2026-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
    });
    assert.equal(r.av, 'av/mail-delivery-receipt/v1');
  });

  it('validates a well-formed mail policy', () => {
    const p = validateMailPolicy({
      av: 'av/mail-policy/v1',
      accept: 'stamp',
      created: '2026-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
    });
    assert.equal(p.accept, 'stamp');
  });

  it('rejects policy with invalid accept value', () => {
    assert.throws(() => validateMailPolicy({
      av: 'av/mail-policy/v1',
      accept: 'denyall',
      created: '2026-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: ownerKey, value: 'sig' },
    }), /expected one of/);
  });
});
