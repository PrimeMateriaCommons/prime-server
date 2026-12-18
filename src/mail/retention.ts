import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Sovereign mail retention, GC, and observability (E7).
 */

export interface RetentionResult {
  removedMessages: number;
  removedQueued: number;
}

/**
 * Remove expired envelopes from `<dataDir>/mail/messages/` and `<dataDir>/mail/queue/`
 * based on each envelope's `expires` (or `expiresAt` for queued entries) timestamp.
 */
export function runRetentionGc(dataDir: string, nowMs = Date.now()): RetentionResult {
  let removedMessages = 0;
  let removedQueued = 0;

  const messagesDir = join(dataDir, 'mail', 'messages');
  try {
    for (const file of readdirSync(messagesDir)) {
      if (!file.endsWith('.json')) continue;
      const fullPath = join(messagesDir, file);
      try {
        const raw = JSON.parse(readFileSync(fullPath, 'utf8')) as {
          envelope?: { expires?: string };
          expires?: string;
        };
        const expiresStr = raw.envelope?.expires ?? raw.expires;
        if (expiresStr && nowMs > new Date(expiresStr).getTime()) {
          rmSync(fullPath, { force: true });
          removedMessages += 1;
        }
      } catch {
        /* ignore malformed or concurrent removal */
      }
    }
  } catch {
    /* messages dir may not exist yet */
  }

  const queueDir = join(dataDir, 'mail', 'queue');
  try {
    for (const file of readdirSync(queueDir)) {
      if (!file.endsWith('.json')) continue;
      const fullPath = join(queueDir, file);
      try {
        const raw = JSON.parse(readFileSync(fullPath, 'utf8')) as { expiresAt?: string };
        if (raw.expiresAt && nowMs > new Date(raw.expiresAt).getTime()) {
          rmSync(fullPath, { force: true });
          removedQueued += 1;
        }
      } catch {
        /* ignore malformed or concurrent removal */
      }
    }
  } catch {
    /* queue dir may not exist yet */
  }

  return { removedMessages, removedQueued };
}

/** Recursively compute total bytes used under `<dataDir>/mail/`. */
export function getMailDiskUsageBytes(dataDir: string): number {
  const mailDir = join(dataDir, 'mail');
  let total = 0;

  function walk(dir: string): void {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      const full = join(dir, name);
      try {
        const st = statSync(full);
        if (st.isDirectory()) {
          walk(full);
        } else {
          total += st.size;
        }
      } catch {
        /* ignore */
      }
    }
  }

  walk(mailDir);
  return total;
}

export interface MailMetrics {
  relayAccepted: number;
  relayRejected: number;
  inboxFetched: number;
  receiptsAccepted: number;
  rateLimited: number;
  totalLatencyMs: number;
  requestCount: number;
}

export function createMailMetrics(): MailMetrics {
  return {
    relayAccepted: 0,
    relayRejected: 0,
    inboxFetched: 0,
    receiptsAccepted: 0,
    rateLimited: 0,
    totalLatencyMs: 0,
    requestCount: 0,
  };
}
