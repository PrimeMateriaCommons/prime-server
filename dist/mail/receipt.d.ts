import type { MailDeliveryReceipt, MailReceipt } from './schemas.ts';
interface SignedReceipt {
    av: string;
    message: string;
    recipient: string;
    received_at: string;
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
/**
 * Sign a receipt. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 */
export declare function signReceipt(receipt: Omit<SignedReceipt, 'sig'> & {
    sig?: {
        alg: string;
        key: string;
        value: string;
    };
}, prefix: string, privateKeyBase64: string): SignedReceipt;
/** Convenience wrapper for server delivery receipts. */
export declare function signDeliveryReceipt(receipt: Omit<MailDeliveryReceipt, 'sig'> & {
    sig?: {
        alg: string;
        key: string;
        value: string;
    };
}, privateKeyBase64: string): MailDeliveryReceipt;
/** Convenience wrapper for recipient receipts. */
export declare function signRecipientReceipt(receipt: Omit<MailReceipt, 'sig'> & {
    sig?: {
        alg: string;
        key: string;
        value: string;
    };
}, privateKeyBase64: string): MailReceipt;
/**
 * Verify a signed receipt. Fail-closed: bad signature → false.
 * @param receipt — signed receipt to verify
 * @param prefix — domain prefix ('av/mail-delivery-receipt/v1\0' or 'av/mail-receipt/v1\0')
 * @param expectedPublicKey — if given, `sig.key` must equal this and be the verifying key
 */
export declare function verifyReceipt(receipt: SignedReceipt, prefix: string, expectedPublicKey?: string): boolean;
/** Convenience wrapper for verifying delivery receipts. */
export declare function verifyDeliveryReceipt(receipt: MailDeliveryReceipt, expectedPublicKey?: string): boolean;
/** Convenience wrapper for verifying recipient receipts. */
export declare function verifyRecipientReceipt(receipt: MailReceipt, expectedPublicKey?: string): boolean;
/** Stable content hash of an envelope for blob addressing. */
export declare function envelopeHash(envelope: Record<string, unknown>): string;
export {};
