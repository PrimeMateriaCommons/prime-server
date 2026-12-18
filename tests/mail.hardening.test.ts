import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TokenBucketLimiter } from '../src/mail/ratelimit.ts';
import { appendAuditLog, readAuditLogs } from '../src/mail/audit.ts';
import { runRetentionGc, getMailDiskUsageBytes, createMailMetrics } from '../src/mail/retention.ts';

describe('mail production hardening (E7)', () => {
  it('TokenBucketLimiter blocks flood and refills over time', () => {
    const limiter = new TokenBucketLimiter({ capacity: 3, refillPerSec: 2 });
    const t0 = 1_000_000;

    assert.equal(limiter.consume('ip:1.2.3.4', 1, t0).allowed, true);
    assert.equal(limiter.consume('ip:1.2.3.4', 1, t0).allowed, true);
    assert.equal(limiter.consume('ip:1.2.3.4', 1, t0).allowed, true);

    const blocked = limiter.consume('ip:1.2.3.4', 1, t0);
    assert.equal(blocked.allowed, false);
    if (!blocked.allowed) {
      assert.ok(blocked.retryAfterMs > 0);
    }

    // Separate key is unaffected
    assert.equal(limiter.consume('ip:5.6.7.8', 1, t0).allowed, true);

    // After 1 second, 2 tokens refill
    assert.equal(limiter.consume('ip:1.2.3.4', 1, t0 + 1000).allowed, true);
  });

  it('appendAuditLog writes append-only JSONL and rotates on size limit', () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-audit-'));
    try {
      const f1 = appendAuditLog(dir, { action: 'relay_accept', address: 'avmail:a', status: 201 }, 50);
      const f2 = appendAuditLog(dir, { action: 'relay_reject', address: 'avmail:b', status: 403, reason: 'bad_sig' }, 50);

      assert.notEqual(f1, f2);
      const entries = readAuditLogs(dir);
      assert.equal(entries.length, 2);
      const actions = entries.map((e) => e.action).sort();
      assert.deepEqual(actions, ['relay_accept', 'relay_reject']);
      const rejected = entries.find((e) => e.action === 'relay_reject');
      assert.equal(rejected?.reason, 'bad_sig');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runRetentionGc removes expired messages and queued entries while keeping active ones', () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-retention-'));
    try {
      const msgDir = join(dir, 'mail', 'messages');
      const qDir = join(dir, 'mail', 'queue');
      mkdirSync(msgDir, { recursive: true });
      mkdirSync(qDir, { recursive: true });

      const now = Date.now();
      writeFileSync(join(msgDir, 'expired.json'), JSON.stringify({ envelope: { expires: new Date(now - 5000).toISOString() } }));
      writeFileSync(join(msgDir, 'active.json'), JSON.stringify({ envelope: { expires: new Date(now + 60_000).toISOString() } }));
      writeFileSync(join(qDir, 'q-expired.json'), JSON.stringify({ expiresAt: new Date(now - 5000).toISOString() }));
      writeFileSync(join(qDir, 'q-active.json'), JSON.stringify({ expiresAt: new Date(now + 60_000).toISOString() }));

      const beforeBytes = getMailDiskUsageBytes(dir);
      assert.ok(beforeBytes > 0);

      const res = runRetentionGc(dir, now);
      assert.equal(res.removedMessages, 1);
      assert.equal(res.removedQueued, 1);
      assert.equal(existsSync(join(msgDir, 'expired.json')), false);
      assert.equal(existsSync(join(msgDir, 'active.json')), true);
      assert.equal(existsSync(join(qDir, 'q-expired.json')), false);
      assert.equal(existsSync(join(qDir, 'q-active.json')), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('createMailMetrics initializes zeroed counters', () => {
    const m = createMailMetrics();
    assert.equal(m.relayAccepted, 0);
    assert.equal(m.rateLimited, 0);
  });
});
