import type { MailEnvelope } from './schemas.ts';
/** Build the signing payload for a mail envelope: domain prefix + canonical unsigned bytes. */
export declare function signingPayload(envelope: Record<string, unknown>): Buffer;
/**
 * Sign a mail envelope. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 * The signature is over `DOMAIN_PREFIX || canonical(unsigned envelope)`.
 */
export declare function signMailEnvelope(envelope: Omit<MailEnvelope, 'sig'> & {
    sig?: {
        alg: string;
        key: string;
        value: string;
    };
}, privateKeyBase64: string): MailEnvelope;
/**
 * Verify a signed mail envelope. Fail-closed: bad signature or address/key mismatch → false.
 * @param envelope — signed envelope to verify
 * @param expectedPublicKey — if given, `sig.key` must equal this and be the verifying key
 */
export declare function verifyMailEnvelope(envelope: MailEnvelope, expectedPublicKey?: string): boolean;
/**
 * Content-addressed message id: sha256 of canonical unsigned envelope.
 * Any byte change changes the id and invalidates the signature.
 */
export declare function messageId(envelope: Record<string, unknown>): string;
