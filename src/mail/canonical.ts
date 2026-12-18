import { createHash } from 'node:crypto';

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

export type CanonicalValue =
  | string
  | boolean
  | number
  | CanonicalValue[]
  | CanonicalObject;

export interface CanonicalObject {
  [key: string]: CanonicalValue;
}

/** Assert a finite integer (rejects floats, NaN, Infinity). */
function assertInt(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
    throw new Error(`Canonical mail: ${path} must be a finite integer, got ${JSON.stringify(value)}`);
  }
  return value;
}

/** Canonicalize a single value. Throws on unsupported types (fail-closed). */
export function canonicalizeValue(value: unknown, path: string): string {
  if (value === null || value === undefined) {
    return '"null"';
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return String(assertInt(value, path));
  if (Array.isArray(value)) {
    const items = value.map((v, i) => canonicalizeValue(v, `${path}[${i}]`));
    return '[' + items.join(',') + ']';
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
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
export function canonicalObject(value: Record<string, unknown>): string {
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
export function canonicalEnvelope(envelope: Record<string, unknown>): string {
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Canonical mail: envelope must be an object');
  }
  const copy = { ...envelope };
  delete (copy as Record<string, unknown>).sig;

  const keys = Object.keys(copy).sort();
  const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalizeValue(copy[k], k));
  return '{' + parts.join(',') + '}';
}

/**
 * Message id = SHA-256 of the canonical unsigned envelope.
 * Content-addressed: any byte change to the envelope changes the id and
 * invalidates the signature.
 */
export function messageId(envelope: Record<string, unknown>): string {
  return 'sha256:' + createHash('sha256').update(canonicalEnvelope(envelope), 'utf8').digest('hex');
}
