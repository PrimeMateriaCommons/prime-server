/**
 * Locate the pinned ML-DSA-87 public key PEM.
 * Checks OS trust store locations first (user XDG data dir), then falls back
 * to repo-relative key files. Fail-closed: throws if no key is found anywhere.
 */
export declare function findPinnedPublicKey(): string;
/**
 * Key identifier = SHA-256 of the pinned public key PEM (for audit logging).
 */
export declare function pinnedKeyId(pem: string): string;
declare function isObject(v: unknown): v is Record<string, unknown>;
export { isObject };
declare function isString(v: unknown): v is string;
export { isString };
/**
 * Verify an ML-DSA-87 signed κ-bundle.
 *
 * Input: { bundle: {...}, signature: "<base64>", key_id: "sha256:...", ... }
 *
 * Returns { verified: boolean, key_id?: string, reason?: string }
 * Fail-closed: returns verified=false if signature missing, invalid, or key mismatch.
 */
export declare function verifyKappaBundle(signed: unknown): {
    verified: boolean;
    key_id?: string;
    reason?: string;
};
interface FailClosedResult {
    allowed: boolean;
    status?: number;
    body?: {
        error: string;
        reason: string;
        key_id?: string;
        policy: string;
    };
}
/**
 * Fail-closed middleware: reject any request that carries an unsigned κ-check.
 * To be used at production/OS boundaries (e.g. /api/attestations, /av/register).
 */
export declare function failClosedKappaCheck(signed: unknown): FailClosedResult;
