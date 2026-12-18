import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, } from 'node:crypto';
import { canonicalObject } from './canonical.ts';
import { deriveAddress, verifyAddressBinding } from './address.ts';
/**
 * Sovereign mailbox identity (E1).
 *
 * Ed25519 signing of mailbox contracts with domain separation and the
 * sig-exclusion anti-malleability pattern carried from E0:
 *   - Sign over canonical(unsigned mailbox contract) — `sig` field excluded.
 *   - Domain separation prefix `"av/mailbox/v1\0"` bound to the bytes, so a
 *     mailbox-contract signature cannot be replayed as a message-envelope,
 *     receipt, or other `.av` contract signature even if canonical bytes collide.
 *   - Address binding: `verifyMailboxContract` recomputes
 *     `deriveAddress(owner_key, generation)` and rejects any mismatch.
 *
 * Keys are software Ed25519. The private key is base64 PKCS8 DER in memory;
 * it is never transmitted by this module and is extractable by anything with
 * file read access — declared residual; E10 upgrades to hardware-bound keys.
 */
const DOMAIN_PREFIX = 'av/mailbox/v1\0';
/** Generate an Ed25519 keypair. Public key is what `owner_key` holds in a mailbox contract. */
export function keygen() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    return {
        publicKey: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
        privateKey: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    };
}
/**
 * Domain-separated signing payload: domain prefix + canonical unsigned contract bytes.
 * The `sig` field is excluded before canonicalization (anti-malleability, symmetric
 * with E0's `messageId = sha256(canonical unsigned envelope)`).
 */
function signingPayload(contract) {
    const copy = { ...contract };
    delete copy.sig;
    const canonical = canonicalObject(copy);
    return Buffer.from(DOMAIN_PREFIX + canonical, 'utf8');
}
/**
 * Sign a mailbox contract. Returns a copy with `sig = { alg: "ed25519", key, value }`.
 * The signature is over `DOMAIN_PREFIX || canonical(unsigned contract)`.
 */
export function signMailboxContract(contract, privateKeyBase64) {
    const privateKey = createPrivateKey({
        key: Buffer.from(privateKeyBase64, 'base64'),
        type: 'pkcs8',
        format: 'der',
    });
    const publicKeyObj = createPublicKey(privateKey);
    const publicKey = Buffer.from(publicKeyObj.export({ type: 'spki', format: 'der' })).toString('base64');
    const payload = signingPayload(contract);
    const sigBuffer = cryptoSign(null, payload, privateKey);
    return {
        ...contract,
        sig: {
            alg: 'ed25519',
            key: publicKey,
            value: Buffer.from(sigBuffer).toString('base64'),
        },
    };
}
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
export function verifyMailboxContract(contract, expectedPublicKey) {
    const { sig } = contract;
    if (!sig || sig.alg !== 'ed25519') {
        throw new Error('Verify mailbox: missing or non-ed25519 signature');
    }
    const signingKey = expectedPublicKey ?? sig.key;
    const publicKey = createPublicKey({
        key: Buffer.from(signingKey, 'base64'),
        type: 'spki',
        format: 'der',
    });
    const payload = signingPayload(contract);
    let signatureValid = false;
    try {
        signatureValid = cryptoVerify(null, payload, publicKey, Buffer.from(sig.value, 'base64'));
    }
    catch {
        signatureValid = false;
    }
    if (!signatureValid) {
        throw new Error(`Verify mailbox: signature invalid for key ${signingKey}`);
    }
    // Address binding: recompute and compare. Fail-closed on mismatch.
    if (!verifyAddressBinding(contract)) {
        throw new Error(`Verify mailbox: address binding mismatch (expected ${deriveAddress(contract.owner_key, contract.generation)}, got ${contract.address})`);
    }
    if (expectedPublicKey !== undefined && signingKey !== expectedPublicKey) {
        throw new Error('Verify mailbox: signing key does not match expected owner key');
    }
    return true;
}
