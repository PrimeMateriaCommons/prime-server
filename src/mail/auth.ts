import { createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto';
import { verify as edVerify } from 'node:crypto';
import { deriveAddress } from './address.ts';

/**
 * Sovereign mailbox authentication (E2).
 *
 * Signed-challenge owner authentication for the inbox and mailbox publish:
 *   1. Client requests a nonce for an address: `GET /avmail/auth/nonce?address=<addr>`
 *   2. Client signs `{ nonce, address, timestamp }` with the mailbox owner key
 *   3. Client presents the signature to `POST /avmail/auth/session` → session token
 *   4. Session token (Bound to address) gates `GET /avmail/inbox/{address}` and
 *      `PUT /avmail/mailbox/{address}`.
 *
 * Nonces are single-use with a short TTL (fail-closed replay protection).
 * Sessions are in-memory for E2; E7 adds persistence, rotation, and idle timeout.
 * The private key never leaves the client; the server only verifies signatures.
 */

const NONCE_TTL_MS = 5 * 60 * 1000;   // 5 minutes
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

interface NonceEntry {
  address: string;
  issuedAt: number;
  used: boolean;
}

interface SessionEntry {
  address: string;
  createdAt: number;
}

/** In-memory nonce store (single-use, TTL). */
export class NonceStore {
  private nonces = new Map<string, NonceEntry>();

  issue(address: string): string {
    const nonce = randomBytes(16).toString('hex');
    this.nonces.set(nonce, { address, issuedAt: Date.now(), used: false });
    this.gc();
    return nonce;
  }

  consume(nonce: string, address: string): boolean {
    const entry = this.nonces.get(nonce);
    if (!entry) return false;
    if (entry.used) return false;
    if (Date.now() - entry.issuedAt > NONCE_TTL_MS) return false;
    if (entry.address !== address) return false;
    entry.used = true;
    return true;
  }

  private gc(): void {
    const now = Date.now();
    for (const [nonce, entry] of this.nonces.entries()) {
      if (now - entry.issuedAt > NONCE_TTL_MS) this.nonces.delete(nonce);
    }
  }

  size(): number {
    this.gc();
    return this.nonces.size;
  }
}

/** In-memory session store (bound to address, TTL). */
export class SessionStore {
  private sessions = new Map<string, SessionEntry>();

  create(address: string): string {
    const token = randomBytes(32).toString('hex');
    this.sessions.set(token, { address, createdAt: Date.now() });
    this.gc();
    return token;
  }

  validate(token: string, address: string): boolean {
    const entry = this.sessions.get(token);
    if (!entry) return false;
    if (Date.now() - entry.createdAt > SESSION_TTL_MS) {
      this.sessions.delete(token);
      return false;
    }
    return entry.address === address;
  }

  /** Address bound to a token, or null if missing/expired (never throws). */
  addressOf(token: string): string | null {
    const entry = this.sessions.get(token);
    if (!entry) return null;
    if (Date.now() - entry.createdAt > SESSION_TTL_MS) {
      this.sessions.delete(token);
      return null;
    }
    return entry.address;
  }

  destroy(token: string): void {
    this.sessions.delete(token);
  }

  private gc(): void {
    const now = Date.now();
    for (const [token, entry] of this.sessions.entries()) {
      if (now - entry.createdAt > SESSION_TTL_MS) this.sessions.delete(token);
    }
  }

  size(): number {
    this.gc();
    return this.sessions.size;
  }
}

/** Shared instances (E2 in-memory; E7 replaces with persistent/rotating store). */
export const nonceStore = new NonceStore();
export const sessionStore = new SessionStore();

/** Challenge payload the client signs: { nonce, address, timestamp }. */
export interface AuthChallenge {
  nonce: string;
  address: string;
  timestamp: string;
}

/** Build the canonical signing payload for an auth challenge. */
export function challengePayload(challenge: AuthChallenge): string {
  return JSON.stringify({
    nonce: challenge.nonce,
    address: challenge.address,
    timestamp: challenge.timestamp,
  });
}

/**
 * Verify an auth challenge signature against a public key.
 * Fail-closed: invalid signature, unknown address, or consumed/expired nonce → false.
 *
 * @param challenge — { nonce, address, timestamp } the client signed
 * @param signatureBase64 — Ed25519 signature over the challenge payload
 * @param publicKey — base64 SPKI DER public key to verify against
 * @param generation — mailbox generation; `deriveAddress(publicKey, generation)` must equal address
 */
export function verifyAuthChallenge(
  challenge: AuthChallenge,
  signatureBase64: string,
  publicKey: string,
  generation: number,
): boolean {
  // Nonce single-use + TTL + address match.
  if (!nonceStore.consume(challenge.nonce, challenge.address)) return false;

  // Address must derive from the public key + generation (self-certifying binding).
  if (challenge.address !== deriveAddress(publicKey, generation)) return false;

  // Signature over challenge payload, verified against the public key.
  // Wrap the base64 SPKI DER in a KeyObject — edVerify needs it, not a raw string.
  let publicKeyObj;
  try {
    publicKeyObj = createPublicKey({ key: Buffer.from(publicKey, 'base64'), type: 'spki', format: 'der' });
  } catch {
    return false;
  }
  try {
    return edVerify(
      null,
      Buffer.from(challengePayload(challenge), 'utf8'),
      publicKeyObj,
      Buffer.from(signatureBase64, 'base64'),
    );
  } catch {
    return false;
  }
}

/** Extract bearer token from Authorization header or X-AV-Session header. */
export function extractToken(headers: Record<string, string | string[] | undefined>): string | null {
  const auth = headers.authorization;
  if (auth) {
    const value = Array.isArray(auth) ? auth[0] : auth;
    const match = value.match(/^Bearer\s+(\S+)$/i);
    if (match) return match[1];
  }
  const session = headers['x-av-session'];
  if (session) return Array.isArray(session) ? session[0] : session;
  return null;
}

/** Constant-time comparison for token validation (defense in depth). */
export function secureEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}
