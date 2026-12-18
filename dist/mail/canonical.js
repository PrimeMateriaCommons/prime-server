import { createHash } from 'node:crypto';
/** Assert a finite integer (rejects floats, NaN, Infinity). */
function assertInt(value, path) {
    if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
        throw new Error(`Canonical mail: ${path} must be a finite integer, got ${JSON.stringify(value)}`);
    }
    return value;
}
/** Canonicalize a single value. Throws on unsupported types (fail-closed). */
export function canonicalizeValue(value, path) {
    if (value === null || value === undefined) {
        return '"null"';
    }
    if (typeof value === 'string')
        return JSON.stringify(value);
    if (typeof value === 'boolean')
        return value ? 'true' : 'false';
    if (typeof value === 'number')
        return String(assertInt(value, path));
    if (Array.isArray(value)) {
        const items = value.map((v, i) => canonicalizeValue(v, `${path}[${i}]`));
        return '[' + items.join(',') + ']';
    }
    if (typeof value === 'object') {
        const obj = value;
        // Skip undefined values — they represent absent fields and must not
        // appear in canonical bytes (consistent with JSON serialization).
        // `null` is explicitly encoded as "null"; `undefined` means absent.
        const keys = Object.keys(obj)
            .filter((k) => obj[k] !== undefined)
            .sort();
        const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalizeValue(obj[k], `${path}.${k}`));
        return '{' + parts.join(',') + '}';
    }
    throw new Error(`Canonical mail: ${path} has unsupported type ${typeof value}`);
}
/**
 * Canonicalize an object as the top-level canonical form.
 * Produces the compact canonical bytes without an object key wrapper.
 * Used by contract signers that prepend a domain-separation prefix.
 */
export function canonicalObject(value) {
    if (!value || typeof value !== 'object') {
        throw new Error('Canonical mail: canonicalObject requires an object');
    }
    return canonicalizeValue(value, '');
}
/**
 * Produce the compact canonical byte representation of a mail envelope
 * *without* its `sig` field. The signature is computed over these bytes;
 * the message id is the SHA-256 of these bytes.
 *
 * The `sig` field is deliberately excluded so that the message id is bound
 * to the envelope content, not to a particular signature (prevents
 * signature malleability: re-signing does not change the id).
 */
export function canonicalEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') {
        throw new Error('Canonical mail: envelope must be an object');
    }
    const copy = { ...envelope };
    delete copy.sig;
    const keys = Object.keys(copy).sort();
    const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalizeValue(copy[k], k));
    return '{' + parts.join(',') + '}';
}
/**
 * Message id = SHA-256 of the canonical unsigned envelope.
 * Content-addressed: any byte change to the envelope changes the id and
 * invalidates the signature.
 */
export function messageId(envelope) {
    return 'sha256:' + createHash('sha256').update(canonicalEnvelope(envelope), 'utf8').digest('hex');
}
