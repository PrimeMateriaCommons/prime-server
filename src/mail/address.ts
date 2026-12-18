import { createHash } from 'node:crypto';
import { validateMailboxContract, type MailboxContract } from './schemas.ts';

/**
 * Sovereign mailbox address derivation.
 *
 * address = "avmail:" + base32( sha256( owner_public_key || mailbox_generation ) )
 *
 * - The address is self-certifying: anyone who has the address can verify
 *   that a mailbox contract claiming that address is signed by the key that
 *   derives it.
 *   `mailbox_generation` starts at 1; a key rotation creates a new
 *   generation and a new address, with a signed `prev` pointer so old mail
 *   can be forwarded.
 * - Human-readable names are petnames — local address-book labels, not
 *   global names. There is no global name authority.
 *
 * base32 is RFC 4648 base32 (uppercase, padded), lowercased for address
 * stability and ease of transcription.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Encode bytes to RFC 4648 base32 (uppercase, padded). */
function base32Encode(data: Uint8Array): string {
  let bits = 0;
  let bitCount = 0;
  let out = '';
  for (const byte of data) {
    bits = (bits << 8) | byte;
    bitCount += 8;
    while (bitCount >= 5) {
      out += BASE32_ALPHABET[(bits >> (bitCount - 5)) & 31];
      bitCount -= 5;
    }
  }
  if (bitCount > 0) {
    out += BASE32_ALPHABET[(bits << (5 - bitCount)) & 31];
  }
  // Pad to a multiple of 8 characters.
  while (out.length % 8 !== 0) out += '=';
  return out.toLowerCase();
}

/**
 * Derive a sovereign mailbox address from an owner public key and
 * mailbox generation.
 */
export function deriveAddress(ownerPublicKey: string, generation: number): string {
  if (typeof ownerPublicKey !== 'string' || ownerPublicKey.length === 0) {
    throw new Error('deriveAddress: owner_public_key must be a non-empty string');
  }
  if (typeof generation !== 'number' || !Number.isInteger(generation) || generation < 1) {
    throw new Error('deriveAddress: generation must be an integer >= 1');
  }
  const hash = createHash('sha256')
    .update(ownerPublicKey, 'utf8')
    .update(String(generation), 'utf8')
    .digest();
  return 'avmail:' + base32Encode(hash);
}

/** Build a signed `av/mailbox/v1` contract (signature left to the caller). */
export function buildMailboxContract(params: {
  ownerKey: string;
  generation: number;
  hosts: string[];
  encryptionKey: string;
  policy: { accept: 'allowlist' | 'request' | 'stamp' | 'open'; receipt: 'required' | 'optional' };
  created: string;
  expires: string;
  prev?: string;
  sig: { alg: 'ed25519'; key: string; value: string };
}): MailboxContract {
  const address = deriveAddress(params.ownerKey, params.generation);
  const contract: MailboxContract = {
    av: 'av/mailbox/v1',
    address,
    owner_key: params.ownerKey,
    generation: params.generation,
    hosts: params.hosts,
    encryption_key: params.encryptionKey,
    policy: params.policy,
    created: params.created,
    expires: params.expires,
    sig: params.sig,
  };
  if (params.prev) contract.prev = params.prev;
  validateMailboxContract(contract);
  return contract;
}

/**
 * Verify that a mailbox contract's address matches the address derived
 * from its owner key + generation. Fail-closed: any mismatch rejects.
 */
export function verifyAddressBinding(contract: MailboxContract): boolean {
  const expected = deriveAddress(contract.owner_key, contract.generation);
  return expected === contract.address;
}
