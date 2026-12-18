/**
 * Structural validators for the sovereign mail contract set (`av/mail/*`).
 *
 * No external dependencies (constitution R6: locked production deps only).
 * Fail-closed: any structural violation rejects the contract/envelope before
 * it is stored or signed.
 *
 * Field reference audit: every field below maps to a field in
 * `contracts/Sovereign email with.md`. Additions/deletions require an ADR
 * amendment and a corresponding test change.
 */
export type SchemaError = {
    path: string;
    message: string;
};
export interface MailboxContract {
    av: 'av/mailbox/v1';
    address: string;
    owner_key: string;
    generation: number;
    hosts: string[];
    encryption_key: string;
    policy: {
        accept: 'allowlist' | 'request' | 'stamp' | 'open';
        receipt: 'required' | 'optional';
    };
    created: string;
    expires: string;
    prev?: string;
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
export declare function validateMailboxContract(value: unknown): MailboxContract;
export interface MailEnvelope {
    av: 'av/mail/v1';
    from: string;
    to: string[];
    thread?: string;
    created: string;
    expires: string;
    subject_ct: string;
    body: {
        alg: string;
        ref: string;
        size: number;
    };
    attachments: {
        name_ct: string;
        ref: string;
        size: number;
        media_type: string;
    }[];
    policy: {
        receipt: 'required' | 'optional';
    };
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
export declare function validateMailEnvelope(value: unknown): MailEnvelope;
export interface MailReceipt {
    av: 'av/mail-receipt/v1';
    message: string;
    recipient: string;
    received_at: string;
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
export declare function validateMailReceipt(value: unknown): MailReceipt;
export interface MailDeliveryReceipt {
    av: 'av/mail-delivery-receipt/v1';
    message: string;
    recipient: string;
    received_at: string;
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
export declare function validateMailDeliveryReceipt(value: unknown): MailDeliveryReceipt;
export interface MailPolicy {
    av: 'av/mail-policy/v1';
    accept: 'allowlist' | 'request' | 'stamp' | 'open';
    description?: string;
    created: string;
    sig: {
        alg: 'ed25519';
        key: string;
        value: string;
    };
}
export declare function validateMailPolicy(value: unknown): MailPolicy;
export declare function canonicalJSON(value: unknown): string;
/** Stable content hash used for blob addressing. */
export declare function contentHash(value: unknown): string;
