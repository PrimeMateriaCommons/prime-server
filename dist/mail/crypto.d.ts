/** x25519 key pair: public key is what `encryption_key` holds in a mailbox contract.
 * Public key is SPKI/DER base64; private key is PKCS8/DER base64. */
export interface X25519KeyPair {
    publicKey: string;
    privateKey: string;
}
/** Generate an x25519 keypair. Public key is SPKI/DER; private key is PKCS8/DER. */
export declare function x25519Keygen(): X25519KeyPair;
/** Encrypt plaintext with AES-256-GCM under a content key. Returns { nonce, ciphertext } as base64. */
export declare function encryptContent(contentKey: Buffer, plaintext: Buffer): {
    nonce: string;
    ciphertext: string;
};
/** Decrypt ciphertext (nonce || ciphertext||tag) with AES-256-GCM under a content key. */
export declare function decryptContent(contentKey: Buffer, nonceBase64: string, ciphertextAndTagBase64: string): Buffer;
/**
 * Wrap a content key to a recipient's x25519 public key.
 * Returns base64 of: sharedSecret-derived key XOR'd with content key (simple KDF wrap).
 * For production (E7) this should be replaced with an authenticated KEM (e.g. HPKE).
 */
export declare function wrapContentKey(contentKey: Buffer, recipientPublicKeyBase64: string, senderPrivateKeyBase64: string): string;
/** Unwrap a content key wrapped to our x25519 private key.
 * @param senderPublicKeyBase64 — the public key used during wrapping (sender's key)
 */
export declare function unwrapContentKey(wrappedBase64: string, senderPublicKeyBase64: string, recipientPrivateKeyBase64: string): Buffer;
/** SHA-256 of a buffer, hex-encoded, for blob addressing. */
export declare function blobRef(buffer: Buffer): string;
