import { type MailboxContract } from './schemas.ts';
/**
 * Derive a sovereign mailbox address from an owner public key and
 * mailbox generation.
 */
export declare function deriveAddress(ownerPublicKey: string, generation: number): string;
/** Build a signed `av/mailbox/v1` contract (signature left to the caller). */
export declare function buildMailboxContract(params: {
    ownerKey: string;
    generation: number;
    hosts: string[];
    encryptionKey: string;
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
}): MailboxContract;
/**
 * Verify that a mailbox contract's address matches the address derived
 * from its owner key + generation. Fail-closed: any mismatch rejects.
 */
export declare function verifyAddressBinding(contract: MailboxContract): boolean;
