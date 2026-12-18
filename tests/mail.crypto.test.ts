import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { randomBytes, createHash } from 'node:crypto';
import {
  x25519Keygen,
  encryptContent,
  decryptContent,
  wrapContentKey,
  unwrapContentKey,
  blobRef,
} from '../src/mail/crypto.ts';

describe('mailbox encryption (E4)', () => {
  it('x25519Keygen produces base64 keys', () => {
    const pair = x25519Keygen();
    assert.equal(typeof pair.publicKey, 'string');
    assert.equal(typeof pair.privateKey, 'string');
    // SPKI/DER public key = 44 bytes; PKCS8/DER private key >= 32 bytes
    assert.ok(Buffer.from(pair.publicKey, 'base64').byteLength >= 32);
    assert.ok(Buffer.from(pair.privateKey, 'base64').byteLength >= 32);
  });

  it('encryptContent / decryptContent round-trip', () => {
    const contentKey = randomBytes(32);
    const plaintext = Buffer.from('hello sovereign email');
    const enc = encryptContent(contentKey, plaintext);
    assert.equal(typeof enc.nonce, 'string');
    assert.equal(typeof enc.ciphertext, 'string');
    const dec = decryptContent(contentKey, enc.nonce, enc.ciphertext);
    assert.deepEqual(dec, plaintext);
  });

  it('decryptContent with wrong content key throws', () => {
    const contentKey = randomBytes(32);
    const wrongKey = randomBytes(32);
    const plaintext = Buffer.from('top secret');
    const enc = encryptContent(contentKey, plaintext);
    assert.throws(() => decryptContent(wrongKey, enc.nonce, enc.ciphertext));
  });

  it('wrapContentKey / unwrapContentKey round-trip', () => {
    const sender = x25519Keygen();
    const recipient = x25519Keygen();
    const contentKey = randomBytes(32);
    const wrapped = wrapContentKey(contentKey, recipient.publicKey, sender.privateKey);
    assert.equal(typeof wrapped, 'string');
    const unwrapped = unwrapContentKey(wrapped, sender.publicKey, recipient.privateKey);
    assert.deepEqual(unwrapped, contentKey);
  });

  it('unwrapContentKey with wrong recipient private key throws / yields different key', () => {
    const sender = x25519Keygen();
    const recipient = x25519Keygen();
    const wrongRecipient = x25519Keygen();
    const contentKey = randomBytes(32);
    const wrapped = wrapContentKey(contentKey, recipient.publicKey, sender.privateKey);
    const unwrapped = unwrapContentKey(wrapped, sender.publicKey, wrongRecipient.privateKey);
    // Wrong key produces a different 32-byte value (fail-closed by design)
    assert.notDeepEqual(unwrapped, contentKey);
  });

  it('blobRef is stable sha256 of buffer', () => {
    const buffer = Buffer.from('deterministic content');
    const ref = blobRef(buffer);
    assert.equal(ref, 'sha256:' + createHash('sha256').update(buffer).digest('hex'));
  });
});
