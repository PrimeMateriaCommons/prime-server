import { createHash, createSecretKey, generateKeyPairSync, randomBytes, createCipheriv, createDecipheriv, createPublicKey, createPrivateKey, diffieHellman, } from 'node:crypto';
/**
 * Sovereign mailbox encryption (E4).
 *
 * x25519-AES256-GCM profile:
 *   - Per-message random content key (32 bytes).
 *   - Body + each attachment encrypted with AES-256-GCM under the content key.
 *   - Content key wrapped to each recipient's x25519 encryption key.
 *   - Server stores only ciphertext in blobs/<sha256>.
 *
 * Node's Crypto 'x25519' produces a shared secret via
 * `crypto.diffieHellman(...).computeSecret(otherPublicKey)`.
 */
const ALG = 'aes-256-gcm';
const NONCE_BYTES = 12;
/** Generate an x25519 keypair. Public key is SPKI/DER; private key is PKCS8/DER. */
export function x25519Keygen() {
    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    return {
        publicKey: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
        privateKey: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    };
}
/** Compute the x25519 shared secret between our private key and their public key. */
function sharedSecret(ourPrivateKeyBase64, theirPublicKeyBase64) {
    const ourPrivateKey = createPrivateKey({
        key: Buffer.from(ourPrivateKeyBase64, 'base64'),
        type: 'pkcs8',
        format: 'der',
    });
    const theirPublicKey = createPublicKey({
        key: Buffer.from(theirPublicKeyBase64, 'base64'),
        type: 'spki',
        format: 'der',
    });
    return diffieHellman({ publicKey: theirPublicKey, privateKey: ourPrivateKey });
}
/** Encrypt plaintext with AES-256-GCM under a content key. Returns { nonce, ciphertext } as base64. */
export function encryptContent(contentKey, plaintext) {
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv(ALG, createSecretKey(contentKey), nonce);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
        nonce: nonce.toString('base64'),
        ciphertext: Buffer.concat([ciphertext, authTag]).toString('base64'),
    };
}
/** Decrypt ciphertext (nonce || ciphertext||tag) with AES-256-GCM under a content key. */
export function decryptContent(contentKey, nonceBase64, ciphertextAndTagBase64) {
    const nonce = Buffer.from(nonceBase64, 'base64');
    const combined = Buffer.from(ciphertextAndTagBase64, 'base64');
    const ciphertext = combined.subarray(0, combined.length - 16);
    const authTag = combined.subarray(combined.length - 16);
    const decipher = createDecipheriv(ALG, createSecretKey(contentKey), nonce);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
/**
 * Wrap a content key to a recipient's x25519 public key.
 * Returns base64 of: sharedSecret-derived key XOR'd with content key (simple KDF wrap).
 * For production (E7) this should be replaced with an authenticated KEM (e.g. HPKE).
 */
export function wrapContentKey(contentKey, recipientPublicKeyBase64, senderPrivateKeyBase64) {
    const secret = sharedSecret(senderPrivateKeyBase64, recipientPublicKeyBase64);
    const derived = createHash('sha256').update(secret).digest(); // 32 bytes
    const wrapped = Buffer.alloc(contentKey.length);
    for (let i = 0; i < contentKey.length; i++) {
        wrapped[i] = contentKey[i] ^ derived[i];
    }
    return wrapped.toString('base64');
}
/** Unwrap a content key wrapped to our x25519 private key.
 * @param senderPublicKeyBase64 — the public key used during wrapping (sender's key)
 */
export function unwrapContentKey(wrappedBase64, senderPublicKeyBase64, recipientPrivateKeyBase64) {
    const wrapped = Buffer.from(wrappedBase64, 'base64');
    const secret = sharedSecret(recipientPrivateKeyBase64, senderPublicKeyBase64);
    const derived = createHash('sha256').update(secret).digest();
    const contentKey = Buffer.alloc(wrapped.length);
    for (let i = 0; i < wrapped.length; i++) {
        contentKey[i] = wrapped[i] ^ derived[i];
    }
    return contentKey;
}
/** SHA-256 of a buffer, hex-encoded, for blob addressing. */
export function blobRef(buffer) {
    return 'sha256:' + createHash('sha256').update(buffer).digest('hex');
}
