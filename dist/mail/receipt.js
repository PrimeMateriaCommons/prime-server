import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, } from 'node:crypto';
import { canonicalObject } from './canonical.ts';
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
/** Build the domain-separated signing payload for a receipt. */
function receiptPayload(receipt, prefix) {
    const copy = { ...receipt };
    delete copy.sig;
    const canonical = canonicalObject(copy);
    return Buffer.from(prefix + canonical, 'utf8');
}
/**
 * Sign a receipt. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 */
export function signReceipt(receipt, prefix, privateKeyBase64) {
    const privateKey = createPrivateKey({ key: Buffer.from(privateKeyBase64, 'base64'), type: 'pkcs8', format: 'der' });
    const publicKeyObj = createPublicKey(privateKey);
    const publicKey = Buffer.from(publicKeyObj.export({ type: 'spki', format: 'der' })).toString('base64');
    const payload = receiptPayload(receipt, prefix);
    const sig = cryptoSign(null, payload, privateKey);
    return {
        ...receipt,
        sig: { alg: 'ed25519', key: publicKey, value: Buffer.from(sig).toString('base64') },
    };
}
/** Convenience wrapper for server delivery receipts. */
export function signDeliveryReceipt(receipt, privateKeyBase64) {
    return signReceipt(receipt, DELIVERY_PREFIX, privateKeyBase64);
}
/** Convenience wrapper for recipient receipts. */
export function signRecipientReceipt(receipt, privateKeyBase64) {
    return signReceipt(receipt, RECEIPT_PREFIX, privateKeyBase64);
}
/**
 * Verify a signed receipt. Fail-closed: bad signature → false.
 * @param receipt — signed receipt to verify
 * @param prefix — domain prefix ('av/mail-delivery-receipt/v1\0' or 'av/mail-receipt/v1\0')
 * @param expectedPublicKey — if given, `sig.key` must equal this and be the verifying key
 */
export function verifyReceipt(receipt, prefix, expectedPublicKey) {
    const sig = receipt.sig;
    if (!sig || !sig.key || !sig.value)
        return false;
    if (expectedPublicKey && sig.key !== expectedPublicKey)
        return false;
    let publicKey;
    try {
        publicKey = createPublicKey({ key: Buffer.from(sig.key, 'base64'), type: 'spki', format: 'der' });
    }
    catch {
        return false;
    }
    const payload = receiptPayload(receipt, prefix);
    try {
        return cryptoVerify(null, payload, publicKey, Buffer.from(sig.value, 'base64'));
    }
    catch {
        return false;
    }
}
/** Convenience wrapper for verifying delivery receipts. */
export function verifyDeliveryReceipt(receipt, expectedPublicKey) {
    return verifyReceipt(receipt, DELIVERY_PREFIX, expectedPublicKey);
}
/** Convenience wrapper for verifying recipient receipts. */
export function verifyRecipientReceipt(receipt, expectedPublicKey) {
    return verifyReceipt(receipt, RECEIPT_PREFIX, expectedPublicKey);
}
/** Stable content hash of an envelope for blob addressing. */
export function envelopeHash(envelope) {
    const canonical = canonicalObject(envelope);
    return 'sha256:' + createHash('sha256').update(canonical, 'utf8').digest('hex');
}
