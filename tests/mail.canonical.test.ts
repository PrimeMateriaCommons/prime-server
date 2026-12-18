import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  canonicalEnvelope,
  messageId,
} from '../src/mail/canonical.ts';

interface MailEnvelope {
  av: string;
  from: string;
  to: string[];
  created: string;
  expires: string;
  subject_ct: string;
  body: { alg: string; ref: string; size: number };
  attachments: { name_ct: string; ref: string; size: number; media_type: string }[];
  policy: { receipt: string };
  sig: { alg: string; key: string; value: string };
}

const baseEnvelope: MailEnvelope = {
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
  sig: { alg: 'ed25519', key: 'key1', value: 'sig1' },
};

describe('canonical mail form', () => {
  it('produces stable canonical bytes regardless of key order', () => {
    const original = canonicalEnvelope(baseEnvelope as unknown as Record<string, unknown>);
    const reordered: Record<string, unknown> = {};
    for (const k of Object.keys(baseEnvelope).reverse()) {
      reordered[k] = baseEnvelope[k as keyof MailEnvelope];
    }
    assert.equal(original, canonicalEnvelope(reordered));
  });

  it('excludes sig from canonical bytes', () => {
    const withSig = { ...baseEnvelope, sig: { alg: 'ed25519', key: 'key2', value: 'sig2' } } as Record<string, unknown>;
    const withoutSig = { ...baseEnvelope } as Record<string, unknown>;
    delete withoutSig.sig;
    assert.equal(
      canonicalEnvelope(withSig as unknown as Record<string, unknown>),
      canonicalEnvelope(withoutSig as unknown as Record<string, unknown>),
    );
  });

  it('changes id when any field changes', () => {
    const id1 = messageId(baseEnvelope as unknown as Record<string, unknown>);
    const mutated = { ...baseEnvelope, body: { ...baseEnvelope.body, size: 101 } };
    assert.notEqual(id1, messageId(mutated as unknown as Record<string, unknown>));
  });

  it('changes id when a nested field changes', () => {
    const id1 = messageId(baseEnvelope as unknown as Record<string, unknown>);
    const mutated = {
      ...baseEnvelope,
      attachments: [{ ...baseEnvelope.attachments[0], media_type: 'application/json' }],
    };
    assert.notEqual(id1, messageId(mutated as unknown as Record<string, unknown>));
  });

  it('rejects floats (fail-closed)', () => {
    assert.throws(() => canonicalEnvelope({ ...baseEnvelope, size: 1.5 }), /finite integer/);
  });

  it('encodes null as the string "null" (valid canonical value)', () => {
    const env = { ...baseEnvelope, subject_ct: null } as Record<string, unknown>;
    assert.equal(canonicalEnvelope(env).includes('"null"'), true);
  });

  it('encodes booleans deterministically (valid canonical value)', () => {
    const env = { ...baseEnvelope, from: true } as Record<string, unknown>;
    const same = { ...baseEnvelope, from: true } as Record<string, unknown>;
    assert.equal(canonicalEnvelope(env), canonicalEnvelope(same));
  });

  it('messageId is deterministic', () => {
    const env = baseEnvelope as unknown as Record<string, unknown>;
    assert.equal(messageId(env), messageId(env));
  });

  it('messageId differs across envelopes', () => {
    const env = baseEnvelope as unknown as Record<string, unknown>;
    assert.notEqual(messageId({ ...env, from: 'avmail:AAAA' }), messageId({ ...env, from: 'avmail:AAAB' }));
  });
});
