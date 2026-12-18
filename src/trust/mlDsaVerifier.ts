import { verify as cryptoVerify, createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Phase 4 Item 2 — OS-pinned ML-DSA-87 verifier with fail-closed unsigned κ-check rejection.
 *
 * Pins the ML-DSA-87 public key from the OS trust store / pinned key file.
 * Verifies signed (claim_kappa, theory_kappa, verdict) bundles offline.
 * Fail-closed: any unsigned κ-check at production/OS boundaries is rejected.
 *
 * NADA/UOR integration: validates each bundle's
 * `nada_contract` reference against the Project NADA / UOR Foundation
 * contract (crates/prime-kuramoto/contracts/Project NADA MIT.md), requiring
 * canon `uor:jcs1-sha256` (RFC 8785 JCS + NFC + ecma_number).
 */

const AV_DIR = join(process.cwd(), 'apps', '.av');
const OS_TRUST_STORE_PATHS = [
  join(process.env.HOME ?? '', '.local', 'share', 'prime-forge', 'ml-dsa-87-public.pem'),
  join(process.env.XDG_DATA_HOME ?? join(process.env.HOME ?? '', '.local', 'share'), 'prime-forge', 'ml-dsa-87-public.pem'),
];
const PINNED_PUBLIC_KEY_PATHS = [
  join(process.cwd(), 'av-keys', 'ml-dsa-87-public.pem'),
  join(AV_DIR, 'keys', 'ml-dsa-87-public.pem'),
  join(process.cwd(), '..', 'prime-kuramoto', 'keys', 'ml-dsa-87-public.pem'),
  join(process.cwd(), 'keys', 'ml-dsa-87-public.pem'),
];

/**
 * Locate the pinned ML-DSA-87 public key PEM.
 * Checks OS trust store locations first (user XDG data dir), then falls back
 * to repo-relative key files. Fail-closed: throws if no key is found anywhere.
 */
export function findPinnedPublicKey(): string {
  for (const p of OS_TRUST_STORE_PATHS) {
    if (existsSync(p)) return readFileSync(p, 'utf8');
  }
  for (const p of PINNED_PUBLIC_KEY_PATHS) {
    if (existsSync(p)) return readFileSync(p, 'utf8');
  }
  throw new Error(
    'No pinned ML-DSA-87 public key found. Place it at ~/.local/share/prime-forge/ml-dsa-87-public.pem or av-keys/ml-dsa-87-public.pem',
  );
}

/**
 * Key identifier = SHA-256 of the pinned public key PEM (for audit logging).
 */
export function pinnedKeyId(pem: string): string {
  return 'sha256:' + createHash('sha256').update(pem, 'utf8').digest('hex');
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export { isObject };

function isString(v: unknown): v is string {
  return typeof v === 'string';
}

export { isString };

/**
 * NADA/UOR contract shape.
 * Contracts/Project NADA MIT.md specifies serialization-invariant content
 * addressing via UOR Foundation nest-uor (RFC 8785 JCS + NFC + ecma_number).
 */
interface NadaContract {
  contract?: string;
  canon?: string;
  canon_description?: string;
  nada_content_hash?: string;
}

/**
 * Validate a bundle's NADA/UOR canonicalization reference when present.
 * Returns the reason string if invalid, or null if valid/not present.
 */
function validateNadaContract(bundle: { nada_contract?: unknown }): string | null {
  const nc = bundle.nada_contract as NadaContract | undefined;
  if (nc === undefined) {
    // NADA contract not required when absent — but if present it must be well-formed
    return null;
  }
  if (!isObject(nc)) {
    return 'NADA_CONTRACT_NOT_OBJECT';
  }
  if (!isString(nc.contract)) {
    return 'NADA_CONTRACT_MISSING_CONTRACT_PATH';
  }
  if (!isString(nc.canon)) {
    return 'NADA_CONTRACT_MISSING_CANON';
  }
  if (!isString(nc.canon_description)) {
    return 'NADA_CONTRACT_MISSING_CANON_DESCRIPTION';
  }
  if (nc.canon !== 'uor:jcs1-sha256') {
    return `NADA_CONTRACT_UNSUPPORTED_CANON: ${nc.canon}`;
  }
  if (!isString(nc.nada_content_hash)) {
    return 'NADA_CONTRACT_MISSING_CONTENT_HASH';
  }
  if (!nc.nada_content_hash.startsWith('sha256:')) {
    return `NADA_CONTRACT_INVALID_CONTENT_HASH: ${nc.nada_content_hash}`;
  }
  return null;
}

/**
 * Verify an ML-DSA-87 signed κ-bundle.
 *
 * Input: { bundle: {...}, signature: "<base64>", key_id: "sha256:...", ... }
 *
 * Returns { verified: boolean, key_id?: string, reason?: string }
 * Fail-closed: returns verified=false if signature missing, invalid, or key mismatch.
 */
export function verifyKappaBundle(signed: unknown): {
  verified: boolean;
  key_id?: string;
  reason?: string;
} {
  // Fail-closed: must be an object
  if (!isObject(signed)) {
    return { verified: false, reason: 'NOT_AN_OBJECT' };
  }

  // Fail-closed: must have a signature
  if (!isString(signed.signature)) {
    return { verified: false, reason: 'MISSING_SIGNATURE' };
  }

  // Fail-closed: must have a bundle
  if (!isObject(signed.bundle)) {
    return { verified: false, reason: 'MISSING_BUNDLE' };
  }

  const b = signed.bundle as { claim_kappa?: unknown; theory_kappa?: unknown; nada_contract?: unknown };

  // Fail-closed: bundle must contain claim_kappa and theory_kappa (κ-check)
  if (!isString(b.claim_kappa) || !isString(b.theory_kappa)) {
    return { verified: false, reason: 'MISSING_KAPPA_CHECK' };
  }

  // Fail-closed: validate NADA/UOR canonicalization reference when present
  const nadaReason = validateNadaContract(b);
  if (nadaReason !== null) {
    return { verified: false, key_id: pinnedKeyId(findPinnedPublicKey()), reason: nadaReason };
  }

  const pem = findPinnedPublicKey();
  const keyId = pinnedKeyId(pem);

  // If key_id is provided, it must match the pinned key
  if (signed.key_id !== undefined && signed.key_id !== keyId) {
    return { verified: false, key_id: keyId, reason: 'KEY_ID_MISMATCH' };
  }

  try {
    const payload = Buffer.from(JSON.stringify(b) + '\n', 'utf8');
    const sig = Buffer.from(signed.signature, 'base64');
    const ok = cryptoVerify(null, payload, pem, sig);
    if (!ok) {
      return { verified: false, key_id: keyId, reason: 'INVALID_SIGNATURE' };
    }
    return { verified: true, key_id: keyId };
  } catch (err) {
    return { verified: false, key_id: keyId, reason: 'VERIFICATION_ERROR: ' + String(err) };
  }
}

interface FailClosedResult {
  allowed: boolean;
  status?: number;
  body?: { error: string; reason: string; key_id?: string; policy: string };
}

/**
 * Fail-closed middleware: reject any request that carries an unsigned κ-check.
 * To be used at production/OS boundaries (e.g. /api/attestations, /av/register).
 */
export function failClosedKappaCheck(signed: unknown): FailClosedResult {
  const result = verifyKappaBundle(signed);
  if (!result.verified) {
    return {
      allowed: false,
      status: 403,
      body: {
        error: 'UNSIGNED_KAPPA_CHECK',
        reason: result.reason ?? 'unknown',
        key_id: result.key_id,
        policy: 'fail_closed',
      },
    };
  }
  return { allowed: true };
}
