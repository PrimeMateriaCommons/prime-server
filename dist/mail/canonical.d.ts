/**
 * Compact canonical mail form (`av/mail/v1`).
 *
 * Design rules (load-bearing for signature + content-addressing security):
 *  - Keys are sorted recursively (deterministic byte representation).
 *  - Only strings, booleans, numbers (integers only), arrays, and objects.
 *  - No floats, no `undefined`, no `null` in signed fields; `null` is
 *    explicitly represented as the string `"null"` when a field is absent.
 *  - No whitespace-insensitive JSON: output is a single compact line.
 *  - Field types are declared, so the same logical value always hashes to
 *    the same bytes regardless of JS serialization quirks.
 *
 * This is a new canonicalization profile, distinct from the av-sdk receipt
 * layer's pretty-printed form. It must have its own field-reference audit
 * and negative controls (see tests/mail.canonical.test.ts).
 */
export type CanonicalValue = string | boolean | number | CanonicalValue[] | CanonicalObject;
export interface CanonicalObject {
    [key: string]: CanonicalValue;
}
/** Canonicalize a single value. Throws on unsupported types (fail-closed). */
export declare function canonicalizeValue(value: unknown, path: string): string;
/**
 * Canonicalize an object as the top-level canonical form.
 * Produces the compact canonical bytes without an object key wrapper.
 * Used by contract signers that prepend a domain-separation prefix.
 */
export declare function canonicalObject(value: Record<string, unknown>): string;
/**
 * Produce the compact canonical byte representation of a mail envelope
 * *without* its `sig` field. The signature is computed over these bytes;
 * the message id is the SHA-256 of these bytes.
 *
 * The `sig` field is deliberately excluded so that the message id is bound
 * to the envelope content, not to a particular signature (prevents
 * signature malleability: re-signing does not change the id).
 */
export declare function canonicalEnvelope(envelope: Record<string, unknown>): string;
/**
 * Message id = SHA-256 of the canonical unsigned envelope.
 * Content-addressed: any byte change to the envelope changes the id and
 * invalidates the signature.
 */
export declare function messageId(envelope: Record<string, unknown>): string;
