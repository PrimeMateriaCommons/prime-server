import { createPublicKey, createPrivateKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalObject } from './canonical.ts';

/**
 * Sovereign mailbox lifecycle (E9): tombstone & self-sovereign reset.
 *
 * Domain-separated signatures:
 *   - Tombstone: `"av/tombstone/v1\0" + canonical(unsigned)`
 *   - Reset:     `"av/reset/v1\0" + canonical(unsigned)` (signed by old owner key)
 */

const TOMBSTONE_DOMAIN = Buffer.from('av/tombstone/v1\0', 'utf8');
const RESET_DOMAIN = Buffer.from('av/reset/v1\0', 'utf8');

export interface TombstoneRecord {
  av: 'av/tombstone/v1';
  address: string;
  reason: string;
  ts: string;
  sig: {
    alg: 'ed25519';
    key: string;
    value: string;
  };
}

export interface ResetRecord {
  av: 'av/reset/v1';
  old_address: string;
  new_address: string;
  new_owner_key: string;
  ts: string;
  sig: {
    alg: 'ed25519';
    key: string;
    value: string;
  };
}

function signDomain(domain: Buffer, unsigned: Record<string, unknown>, privateKeyB64: string, publicKeyB64: string): {
  alg: 'ed25519';
  key: string;
  value: string;
} {
  const payload = Buffer.concat([domain, Buffer.from(canonicalObject(unsigned), 'utf8')]);
  const privKey = createPrivateKey({
    key: Buffer.from(privateKeyB64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sigBytes = cryptoSign(null, payload, privKey);
  return {
    alg: 'ed25519',
    key: publicKeyB64,
    value: sigBytes.toString('base64'),
  };
}

function verifyDomain(domain: Buffer, record: Record<string, unknown>, expectedPublicKeyB64: string): boolean {
  const sig = record.sig as { alg?: string; key?: string; value?: string } | undefined;
  if (!sig || sig.alg !== 'ed25519' || sig.key !== expectedPublicKeyB64 || !sig.value) {
    return false;
  }
  const unsigned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (k !== 'sig') unsigned[k] = v;
  }
  try {
    const payload = Buffer.concat([domain, Buffer.from(canonicalObject(unsigned), 'utf8')]);
    const pubKey = createPublicKey({
      key: Buffer.from(expectedPublicKeyB64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(null, payload, pubKey, Buffer.from(sig.value, 'base64'));
  } catch {
    return false;
  }
}

export function signTombstone(
  address: string,
  reason: string,
  ownerKeyPair: { publicKey: string; privateKey: string },
  ts = new Date().toISOString(),
): TombstoneRecord {
  const unsigned = { av: 'av/tombstone/v1' as const, address, reason, ts };
  return {
    ...unsigned,
    sig: signDomain(TOMBSTONE_DOMAIN, unsigned, ownerKeyPair.privateKey, ownerKeyPair.publicKey),
  };
}

export function verifyTombstone(record: TombstoneRecord, ownerPublicKeyB64: string): boolean {
  if (record.av !== 'av/tombstone/v1') return false;
  return verifyDomain(TOMBSTONE_DOMAIN, record as unknown as Record<string, unknown>, ownerPublicKeyB64);
}

/**
 * Self-sovereign reset: signed by the old owner key.
 */
export function signReset(
  oldAddress: string,
  newAddress: string,
  newOwnerKey: string,
  oldOwnerKeyPair: { publicKey: string; privateKey: string },
  ts = new Date().toISOString(),
): ResetRecord {
  const unsigned = {
    av: 'av/reset/v1' as const,
    old_address: oldAddress,
    new_address: newAddress,
    new_owner_key: newOwnerKey,
    ts,
  };
  return {
    ...unsigned,
    sig: signDomain(RESET_DOMAIN, unsigned, oldOwnerKeyPair.privateKey, oldOwnerKeyPair.publicKey),
  };
}

export function verifyReset(record: ResetRecord, oldOwnerPublicKeyB64: string): boolean {
  if (record.av !== 'av/reset/v1') return false;
  return verifyDomain(RESET_DOMAIN, record as unknown as Record<string, unknown>, oldOwnerPublicKeyB64);
}

export function saveTombstone(dataDir: string, record: TombstoneRecord): void {
  const dir = join(dataDir, 'mail', 'lifecycle');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, `${record.address}.tombstone.json`), JSON.stringify(record, null, 2), 'utf8');
}

export function isTombstoned(dataDir: string, address: string): boolean {
  return existsSync(join(dataDir, 'mail', 'lifecycle', `${address}.tombstone.json`));
}

export function saveReset(dataDir: string, record: ResetRecord): void {
  const dir = join(dataDir, 'mail', 'lifecycle');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, `${record.old_address}.reset.json`), JSON.stringify(record, null, 2), 'utf8');
}

export function getReset(dataDir: string, oldAddress: string): ResetRecord | null {
  const p = join(dataDir, 'mail', 'lifecycle', `${oldAddress}.reset.json`);
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, 'utf8')) as ResetRecord;
}
