import type { MailboxContract } from './schemas.ts';
export interface SigningKeyPair {
    publicKey: string;
    privateKey: string;
}
export interface MailboxSignature {
    alg: 'ed25519';
    key: string;
    value: string;
}
/** Generate an Ed25519 keypair. Public key is what `owner_key` holds in a mailbox contract. */
export declare function keygen(): SigningKeyPair;
/**
 * Sign a mailbox contract. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 * The signature is over `DOMAIN_PREFIX || canonical(unsigned contract)`.
 */
export declare function signMailboxContract(contract: Omit<MailboxContract, 'sig'> & {
    sig?: MailboxSignature;
}, privateKeyBase64: string): MailboxContract;
/**
 * Verify a signed mailbox contract.
 * Checks: signature verifies against `sig.key` over domain-separated canonical bytes,
 * and `deriveAddress(owner_key, generation) == contract.address`.
 * Fail-closed: any mismatch throws.
 *
 * @param contract — signed mailbox contract
 * @param expectedPublicKey — if given, the signing key must equal this (used when the
 *        caller knows which key should have signed, independent of `sig.key`)
 */
export declare function verifyMailboxContract(contract: MailboxContract, expectedPublicKey?: string): boolean;
