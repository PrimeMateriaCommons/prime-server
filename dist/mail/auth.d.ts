/** In-memory nonce store (single-use, TTL). */
export declare class NonceStore {
    private nonces;
    issue(address: string): string;
    consume(nonce: string, address: string): boolean;
    private gc;
    size(): number;
}
/** In-memory session store (bound to address, TTL). */
export declare class SessionStore {
    private sessions;
    create(address: string): string;
    validate(token: string, address: string): boolean;
    /** Address bound to a token, or null if missing/expired (never throws). */
    addressOf(token: string): string | null;
    destroy(token: string): void;
    private gc;
    size(): number;
}
/** Shared instances (E2 in-memory; E7 replaces with persistent/rotating store). */
export declare const nonceStore: NonceStore;
export declare const sessionStore: SessionStore;
/** Challenge payload the client signs: { nonce, address, timestamp }. */
export interface AuthChallenge {
    nonce: string;
    address: string;
    timestamp: string;
}
/** Build the canonical signing payload for an auth challenge. */
export declare function challengePayload(challenge: AuthChallenge): string;
/**
 * Verify an auth challenge signature against a public key.
 * Fail-closed: invalid signature, unknown address, or consumed/expired nonce → false.
 *
 * @param challenge — { nonce, address, timestamp } the client signed
 * @param signatureBase64 — Ed25519 signature over the challenge payload
 * @param publicKey — base64 SPKI DER public key to verify against
 * @param generation — mailbox generation; `deriveAddress(publicKey, generation)` must equal address
 */
export declare function verifyAuthChallenge(challenge: AuthChallenge, signatureBase64: string, publicKey: string, generation: number): boolean;
/** Extract bearer token from Authorization header or X-AV-Session header. */
export declare function extractToken(headers: Record<string, string | string[] | undefined>): string | null;
/** Constant-time comparison for token validation (defense in depth). */
export declare function secureEqual(a: string, b: string): boolean;
