import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalObject } from './canonical.ts';
import type { MailDeliveryReceipt, MailReceipt } from './schemas.ts';

/**
 * Sovereign mailbox receipts (E3).
 *
 * Two receipt kinds:
 *   - Server delivery receipt (av/mail-delivery-receipt/v1): signed by the
 *     prime-server node key at relay time. Proves the host accepted the envelope.
 *   - Recipient receipt (av/mail-receipt/v1): signed by the recipient's owner
 *     key on the client side. Proves the recipient's client accepted/decrypted.
 *
 * Both reference the message id; tampering breaks the signature.
 */

const DELIVERY_PREFIX = 'av/mail-delivery-receipt/v1\0';
const RECEIPT_PREFIX = 'av/mail-receipt/v1\0';

interface SignedReceipt {
  av: string;
  message: string;
  recipient: string;
  received_at: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}

/** Build the domain-separated signing payload for a receipt. */
function receiptPayload(receipt: Record<string, unknown>, prefix: string): Buffer {
  const copy = { ...receipt };
  delete (copy as Record<string, unknown>).sig;
  const canonical = canonicalObject(copy as Record<string, unknown>);
  return Buffer.from(prefix + canonical, 'utf8');
}

/**
 * Sign a receipt. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 */
export function signReceipt(
  receipt: Omit<SignedReceipt, 'sig'> & { sig?: { alg: string; key: string; value: string } },
  prefix: string,
  privateKeyBase64: string,
): SignedReceipt {
  const privateKey = createPrivateKey({ key: Buffer.from(privateKeyBase64, 'base64'), type: 'pkcs8', format: 'der' });
  const publicKeyObj = createPublicKey(privateKey);
  const publicKey = Buffer.from(publicKeyObj.export({ type: 'spki', format: 'der' }) as Uint8Array).toString('base64');
  const payload = receiptPayload(receipt as unknown as Record<string, unknown>, prefix);
  const sig = cryptoSign(null, payload, privateKey);
  return {
    ...receipt,
    sig: { alg: 'ed25519', key: publicKey, value: Buffer.from(sig).toString('base64') },
  } as SignedReceipt;
}

/** Convenience wrapper for server delivery receipts. */
export function signDeliveryReceipt(
  receipt: Omit<MailDeliveryReceipt, 'sig'> & { sig?: { alg: string; key: string; value: string } },
  privateKeyBase64: string,
): MailDeliveryReceipt {
  return signReceipt(receipt, DELIVERY_PREFIX, privateKeyBase64) as MailDeliveryReceipt;
}

/** Convenience wrapper for recipient receipts. */
export function signRecipientReceipt(
  receipt: Omit<MailReceipt, 'sig'> & { sig?: { alg: string; key: string; value: string } },
  privateKeyBase64: string,
): MailReceipt {
  return signReceipt(receipt, RECEIPT_PREFIX, privateKeyBase64) as MailReceipt;
}

/**
 * Verify a signed receipt. Fail-closed: bad signature → false.
 * @param receipt — signed receipt to verify
 * @param prefix — domain prefix ('av/mail-delivery-receipt/v1\0' or 'av/mail-receipt/v1\0')
 * @param expectedPublicKey — if given, `sig.key` must equal this and be the verifying key
 */
export function verifyReceipt(
  receipt: SignedReceipt,
  prefix: string,
  expectedPublicKey?: string,
): boolean {
  const sig = receipt.sig;
  if (!sig || !sig.key || !sig.value) return false;
  if (expectedPublicKey && sig.key !== expectedPublicKey) return false;

  let publicKey;
  try {
    publicKey = createPublicKey({ key: Buffer.from(sig.key, 'base64'), type: 'spki', format: 'der' });
  } catch {
    return false;
  }

  const payload = receiptPayload(receipt as unknown as Record<string, unknown>, prefix);
  try {
    return cryptoVerify(null, payload, publicKey, Buffer.from(sig.value, 'base64'));
  } catch {
    return false;
  }
}

/** Convenience wrapper for verifying delivery receipts. */
export function verifyDeliveryReceipt(receipt: MailDeliveryReceipt, expectedPublicKey?: string): boolean {
  return verifyReceipt(receipt as SignedReceipt, DELIVERY_PREFIX, expectedPublicKey);
}

/** Convenience wrapper for verifying recipient receipts. */
export function verifyRecipientReceipt(receipt: MailReceipt, expectedPublicKey?: string): boolean {
  return verifyReceipt(receipt as SignedReceipt, RECEIPT_PREFIX, expectedPublicKey);
}

/** Stable content hash of an envelope for blob addressing. */
export function envelopeHash(envelope: Record<string, unknown>): string {
  const canonical = canonicalObject(envelope as Record<string, unknown>);
  return 'sha256:' + createHash('sha256').update(canonical, 'utf8').digest('hex');
}
