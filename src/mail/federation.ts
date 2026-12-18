import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  readdirSync,
  rmSync,
} from 'node:fs';
import { join } from 'node:path';
import { deriveAddress } from './address.ts';
import { signMailboxContract, verifyMailboxContract } from './identity.ts';
import type { MailboxContract } from './schemas.ts';

/**
 * Sovereign mailbox federation (E6).
 *
 * Cross-host mail delivery: a mailbox contract lists one or more prime-server
 * hosts. A sender verifies the recipient's contract signature (E1), then
 * submits the envelope to one of the listed hosts. If unreachable, the
 * envelope is queued for store-and-forward retry until its `expires` time.
 *
 * Messages are content-addressed (id = sha256(canonical unsigned envelope)),
 * so mirrors can store identical envelopes and the recipient can pull from
 * any listed host via authenticated inbox (E2).
 */

export interface FederationHost {
  url: string;
  lastFailure?: number; // epoch ms of last failed attempt
  failureCount: number;
}

/** Extract the list of federation hosts from a verified mailbox contract. */
export function resolveHosts(contract: { hosts: string[] }): FederationHost[] {
  return contract.hosts.map((url) => ({ url, failureCount: 0 }));
}

/** Pick the host with the fewest failures (simple round-robin-ish selection). */
export function selectHost(hosts: FederationHost[]): FederationHost | null {
  if (hosts.length === 0) return null;
  return hosts.reduce((best, h) =>
    h.failureCount < best.failureCount ? h : best,
  );
}

/** Record a failed delivery attempt against a host. */
export function recordFailure(hosts: FederationHost[], url: string): void {
  const host = hosts.find((h) => h.url === url);
  if (host) {
    host.lastFailure = Date.now();
    host.failureCount += 1;
  }
}

/**
 * Submit a signed envelope to a single host's /avmail/relay endpoint.
 * Returns the host's response (delivery receipt on success).
 * Throws on network failure or non-2xx response.
 */
export async function submitToHost(
  host: string,
  envelope: unknown,
  timeoutMs = 10_000,
): Promise<{ status: number; body: unknown }> {
  const res = await fetch(`${host}/avmail/relay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(envelope),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  return { status: res.status, body };
}

/**
 * Queue directory layout (under config.dataDir):
 *   mail/queue/<message-id>.json   # { envelope, expiresAt, attempts, lastAttempt }
 */
export interface QueueEntry {
  envelope: unknown;
  expiresAt: string; // ISO timestamp
  attempts: number;
  lastAttempt?: number;
}

const QUEUE_DIR = 'mail/queue';
const MAX_ATTEMPTS = 10;

/** Ensure the queue directory exists. */
export function ensureQueueDir(dataDir: string): string {
  const dir = join(dataDir, QUEUE_DIR);
  mkdirSync(dir, { recursive: true });
  return dir;
}

/** Path for a queued envelope. */
export function queuePath(dataDir: string, messageId: string): string {
  return join(dataDir, QUEUE_DIR, `${messageId}.json`);
}

/** Enqueue an envelope for store-and-forward retry. */
export function enqueue(dataDir: string, messageId: string, entry: QueueEntry): void {
  const dir = ensureQueueDir(dataDir);
  writeFileSync(queuePath(dataDir, messageId), JSON.stringify(entry, null, 2), 'utf8');
}

/** List all queued entries. */
export function listQueue(dataDir: string): Array<{ messageId: string; entry: QueueEntry }> {
  const dir = ensureQueueDir(dataDir);
  const files = readdirSync(dir).filter((f: string) => f.endsWith('.json'));
  return files.map((f: string) => {
    const raw = readFileSync(join(dir, f), 'utf8');
    const entry: QueueEntry = JSON.parse(raw);
    return { messageId: f.replace(/\.json$/, ''), entry };
  });
}

/** Remove a queued entry once delivered or expired. */
export function dequeue(dataDir: string, messageId: string): void {
  try {
    rmSync(queuePath(dataDir, messageId), { force: true });
  } catch {
    /* ignore missing file */
  }
}

/**
 * Process the store-and-forward queue: retry each queued envelope against its
 * recipient's hosts. Delivered entries are removed; expired entries are dropped.
 * Returns the count of successfully delivered entries.
 */
export async function processQueue(
  dataDir: string,
  resolveHostsFor: (address: string) => Promise<FederationHost[] | null>,
  submit: (host: string, envelope: unknown) => Promise<{ status: number; body: unknown }> = submitToHost,
): Promise<{ delivered: number; dropped: number; retried: number }> {
  const entries = listQueue(dataDir);
  let delivered = 0;
  let dropped = 0;
  let retried = 0;

  for (const { messageId, entry } of entries) {
    const now = Date.now();
    if (now > new Date(entry.expiresAt).getTime()) {
      dequeue(dataDir, messageId);
      dropped += 1;
      continue;
    }

    // Determine recipient address from envelope.to[0]
    const envelope = entry.envelope as { to?: string[] };
    const recipient = envelope.to?.[0];
    if (!recipient) {
      dequeue(dataDir, messageId);
      dropped += 1;
      continue;
    }

    const hosts = await resolveHostsFor(recipient);
    if (!hosts || hosts.length === 0) {
      // No hosts known yet; keep queued for retry
      retried += 1;
      continue;
    }

    let sent = false;
    for (const host of hosts) {
      try {
        const result = await submit(host.url, entry.envelope);
        if (result.status === 200 || result.status === 201) {
          dequeue(dataDir, messageId);
          delivered += 1;
          sent = true;
          break;
        }
        if (result.status === 409) {
          // Duplicate — already delivered elsewhere
          dequeue(dataDir, messageId);
          delivered += 1;
          sent = true;
          break;
        }
        recordFailure(hosts, host.url);
      } catch {
        recordFailure(hosts, host.url);
      }
    }

    if (!sent) {
      entry.attempts += 1;
      entry.lastAttempt = now;
      if (entry.attempts >= MAX_ATTEMPTS) {
        dequeue(dataDir, messageId);
        dropped += 1;
      } else {
        enqueue(dataDir, messageId, entry);
        retried += 1;
      }
    }
  }

  return { delivered, dropped, retried };
}

/**
 * Rotate a mailbox to a new owner keypair, incrementing generation and
 * linking `prev` to the previous contract's address.
 */
export function rotateMailbox(
  prevContract: MailboxContract,
  newKeyPair: { publicKey: string; privateKey: string },
  opts?: { hosts?: string[]; policy?: MailboxContract['policy'] },
): MailboxContract {
  const generation = prevContract.generation + 1;
  const address = deriveAddress(newKeyPair.publicKey, generation);
  const unsigned = {
    av: 'av/mailbox/v1' as const,
    address,
    owner_key: newKeyPair.publicKey,
    encryption_key: prevContract.encryption_key,
    hosts: opts?.hosts ?? prevContract.hosts,
    generation,
    created: prevContract.created,
    expires: prevContract.expires,
    policy: opts?.policy ?? prevContract.policy,
    prev: prevContract.address,
  };
  return signMailboxContract(unsigned, newKeyPair.privateKey);
}

/**
 * Validate a rotation chain of mailbox contracts ordered newest-to-oldest
 * (`[current, ..., genesis]`). Every contract must pass signature and address
 * binding verification, and each `prev` pointer must match the next contract's
 * address with strictly decreasing generation.
 */
export function verifyRotationChain(
  contracts: MailboxContract[],
): { valid: true } | { valid: false; reason: string } {
  if (contracts.length === 0) {
    return { valid: false, reason: 'empty_rotation_chain' };
  }

  for (let i = 0; i < contracts.length; i++) {
    const current = contracts[i];
    if (!verifyMailboxContract(current)) {
      return { valid: false, reason: `invalid_contract_at_${i}` };
    }
    if (i < contracts.length - 1) {
      const prev = contracts[i + 1];
      if (current.prev !== prev.address) {
        return { valid: false, reason: `prev_mismatch_at_${i}` };
      }
      if (current.generation <= prev.generation) {
        return { valid: false, reason: `generation_not_increasing_at_${i}` };
      }
    }
  }

  return { valid: true };
}
