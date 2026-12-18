import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createHardwareKey, verifyHardwareRegistration } from '../src/mail/hardware.ts';

describe('mailbox hardware upgrade (E10)', () => {
  it('E10.1 + E10.4: key is non-extractable and signing is gated by passkey', () => {
    const hw = createHardwareKey('passkey-secret-123');
    assert.equal(hw.extractable, false);
    assert.equal('privateKey' in hw, false);

    const challenge = Buffer.from('challenge-nonce', 'utf8');
    assert.throws(() => hw.signWithPasskey(challenge, 'wrong-passkey'), /PASSKEY_UNLOCK_REQUIRED/);
    const sig = hw.signWithPasskey(challenge, 'passkey-secret-123');
    assert.ok(sig.length > 0);
  });

  it('E10.2: valid attestation passes; failed attestation is a finding', () => {
    const hwGood = createHardwareKey('pk', { vendor: 'enclave', quote: 'q1', valid: true });
    const challenge = Buffer.from('c1', 'utf8');
    const sigGood = hwGood.signWithPasskey(challenge, 'pk');
    const resGood = verifyHardwareRegistration({
      publicKeyB64: hwGood.publicKey,
      challenge,
      signature: sigGood,
      attestation: hwGood.getAttestation(),
    });
    assert.deepEqual(resGood, { accepted: true });

    const hwBad = createHardwareKey('pk', { vendor: 'enclave', quote: 'q2', valid: false });
    const sigBad = hwBad.signWithPasskey(challenge, 'pk');
    const resBad = verifyHardwareRegistration({
      publicKeyB64: hwBad.publicKey,
      challenge,
      signature: sigBad,
      attestation: hwBad.getAttestation(),
    });
    assert.equal(resBad.accepted, false);
    assert.equal(resBad.finding, 'ATTESTATION_FAILED');
  });

  it('E10.3: unavailable attestation falls back to declared tofu_fallback residual', () => {
    const hw = createHardwareKey('pk', null);
    const challenge = Buffer.from('c2', 'utf8');
    const sig = hw.signWithPasskey(challenge, 'pk');
    const res = verifyHardwareRegistration({
      publicKeyB64: hw.publicKey,
      challenge,
      signature: sig,
      attestation: hw.getAttestation(),
    });
    assert.deepEqual(res, { accepted: true, residual: 'tofu_fallback' });
  });

  it('E10.5 + E10.6: TOTP-only registration is rejected; recovery blob is present', () => {
    const hw = createHardwareKey('pk');
    const res = verifyHardwareRegistration({
      publicKeyB64: hw.publicKey,
      challenge: Buffer.from('c3', 'utf8'),
      totpCode: '123456',
      attestation: hw.getAttestation(),
    });
    assert.equal(res.accepted, false);
    assert.equal(res.finding, 'SIGNATURE_REQUIRED_2FA_INSUFFICIENT');

    const recovery = hw.exportRecoveryBlob();
    assert.equal(recovery.cipher, 'aes-256-gcm');
    assert.ok(recovery.blob.length > 0);
    assert.ok(recovery.fingerprint.length === 64);
  });
});
