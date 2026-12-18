import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalObject } from './canonical.ts';
import type { MailEnvelope } from './schemas.ts';

/**
 * Sovereign mailbox messages (E3).
 *
 * Content-addressed signed envelopes:
 *   id = sha256(canonical(unsigned envelope))   -- anti-malleable, dedup-friendly
 *   signature over "av/mail/v1\0" || canonical(unsigned envelope)
 *   sig field excluded before canonicalization (same as E1 mailbox contracts)
 *
 * Server stores ciphertext only; decryption is client-side (E4).
 */

const DOMAIN_PREFIX = 'av/mail/v1\0';

/** Build the signing payload for a mail envelope: domain prefix + canonical unsigned bytes. */
export function signingPayload(envelope: Record<string, unknown>): Buffer {
  const copy = { ...envelope };
  delete (copy as Record<string, unknown>).sig;
  const canonical = canonicalObject(copy as Record<string, unknown>);
  return Buffer.from(DOMAIN_PREFIX + canonical, 'utf8');
}

/**
 * Sign a mail envelope. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 * The signature is over `DOMAIN_PREFIX || canonical(unsigned envelope)`.
 */
export function signMailEnvelope(
  envelope: Omit<MailEnvelope, 'sig'> & { sig?: { alg: string; key: string; value: string } },
  privateKeyBase64: string,
): MailEnvelope {
  const privateKey = createPrivateKey({ key: Buffer.from(privateKeyBase64, 'base64'), type: 'pkcs8', format: 'der' });
  const publicKeyObj = createPublicKey(privateKey);
  const publicKey = Buffer.from(publicKeyObj.export({ type: 'spki', format: 'der' }) as Uint8Array).toString('base64');
  const payload = signingPayload(envelope as Record<string, unknown>);
  const sig = cryptoSign(null, payload, privateKey);
  return {
    ...envelope,
    sig: { alg: 'ed25519', key: publicKey, value: Buffer.from(sig).toString('base64') },
  } as MailEnvelope;
}

/**
 * Verify a signed mail envelope. Fail-closed: bad signature or address/key mismatch → false.
 * @param envelope — signed envelope to verify
 * @param expectedPublicKey — if given, `sig.key` must equal this and be the verifying key
 */
export function verifyMailEnvelope(envelope: MailEnvelope, expectedPublicKey?: string): boolean {
  const sig = envelope.sig;
  if (!sig || !sig.key || !sig.value) return false;
  if (expectedPublicKey && sig.key !== expectedPublicKey) return false;

  let publicKey;
  try {
    publicKey = createPublicKey({ key: Buffer.from(sig.key, 'base64'), type: 'spki', format: 'der' });
  } catch {
    return false;
  }

  const payload = signingPayload(envelope as unknown as Record<string, unknown>);
  try {
    return cryptoVerify(null, payload, publicKey, Buffer.from(sig.value, 'base64'));
  } catch {
    return false;
  }
}

/**
 * Content-addressed message id: sha256 of canonical unsigned envelope.
 * Any byte change changes the id and invalidates the signature.
 */
export function messageId(envelope: Record<string, unknown>): string {
  return 'sha256:' + createHash('sha256').update(signingPayload(envelope)).digest('hex');
}
