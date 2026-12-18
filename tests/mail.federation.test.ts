import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  resolveHosts,
  selectHost,
  recordFailure,
  enqueue,
  dequeue,
  listQueue,
  ensureQueueDir,
  queuePath,
  processQueue,
  rotateMailbox,
  verifyRotationChain,
} from '../src/mail/federation.ts';
import { keygen, signMailboxContract } from '../src/mail/identity.ts';
import { deriveAddress } from '../src/mail/address.ts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

describe('mailbox federation (E6)', () => {
  it('resolveHosts extracts hosts from a verified contract', () => {
    const contract = { hosts: ['https://host1.example', 'https://host2.example'] };
    const hosts = resolveHosts(contract);
    assert.equal(hosts.length, 2);
    assert.equal(hosts[0].url, 'https://host1.example');
    assert.equal(hosts[1].url, 'https://host2.example');
    assert.equal(hosts[0].failureCount, 0);
    assert.equal(hosts[1].failureCount, 0);
  });

  it('resolveHosts returns empty for no hosts', () => {
    const hosts = resolveHosts({ hosts: [] });
    assert.equal(hosts.length, 0);
  });

  it('selectHost picks host with fewest failures', () => {
    const hosts = resolveHosts({ hosts: ['https://a.example', 'https://b.example', 'https://c.example'] });
    assert.equal(selectHost(hosts)?.url, 'https://a.example');
  });

  it('recordFailure increments failure count', () => {
    const hosts = resolveHosts({ hosts: ['https://a.example', 'https://b.example'] });
    recordFailure(hosts, 'https://a.example');
    recordFailure(hosts, 'https://a.example');
    assert.equal(hosts[0].failureCount, 2);
    assert.equal(hosts[1].failureCount, 0);
  });

  it('selectHost avoids failed hosts', () => {
    const hosts = resolveHosts({ hosts: ['https://a.example', 'https://b.example'] });
    recordFailure(hosts, 'https://a.example');
    assert.equal(selectHost(hosts)?.url, 'https://b.example');
  });

  it('selectHost returns null for empty list', () => {
    assert.equal(selectHost([]), null);
  });

  it('enqueue / dequeue / listQueue round-trip', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-federation-'));
    try {
      ensureQueueDir(dir);
      const messageId = 'sha256:abcdef';
      const entry = {
        envelope: { av: 'av/mail/v1', to: ['avmail:test'] },
        expiresAt: new Date(Date.now() + 3600000).toISOString(),
        attempts: 0,
      };
      enqueue(dir, messageId, entry);

      const listed = listQueue(dir);
      assert.equal(listed.length, 1);
      assert.equal(listed[0].messageId, messageId);
      assert.equal(listed[0].entry.attempts, 0);

      dequeue(dir, messageId);
      assert.equal(listQueue(dir).length, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('queuePath produces correct path', () => {
    const dir = '/tmp/data';
    const path = queuePath(dir, 'sha256:abc');
    assert.equal(path, join(dir, 'mail/queue', 'sha256:abc.json'));
  });

  it('processQueue is exported', async () => {
    // Just verify processQueue exists and can be called with empty queue
    const dir = mkdtempSync(join(tmpdir(), 'prime-federation-2-'));
    try {
      const { processQueue } = await import('../src/mail/federation.ts');
      const result = await processQueue(dir, async () => null);
      assert.equal(result.delivered, 0);
      assert.equal(result.dropped, 0);
      assert.equal(result.retried, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('processQueue falls back to second host when first is unreachable', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-federation-fallback-'));
    try {
      const msgId = 'sha256:fallback1';
      enqueue(dir, msgId, {
        envelope: { av: 'av/mail/v1', to: ['avmail:recip'] },
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        attempts: 0,
      });

      const attempted: string[] = [];
      const result = await processQueue(
        dir,
        async () => resolveHosts({ hosts: ['https://down.example', 'https://up.example'] }),
        async (host) => {
          attempted.push(host);
          if (host === 'https://down.example') throw new Error('ECONNREFUSED');
          return { status: 200, body: { ok: true } };
        },
      );

      assert.deepEqual(attempted, ['https://down.example', 'https://up.example']);
      assert.equal(result.delivered, 1);
      assert.equal(listQueue(dir).length, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('processQueue retries when all hosts fail and delivers when host returns', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-federation-retry-'));
    try {
      const msgId = 'sha256:retry1';
      enqueue(dir, msgId, {
        envelope: { av: 'av/mail/v1', to: ['avmail:recip'] },
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        attempts: 0,
      });

      let hostUp = false;
      const first = await processQueue(
        dir,
        async () => resolveHosts({ hosts: ['https://flaky.example'] }),
        async () => {
          if (!hostUp) throw new Error('ECONNREFUSED');
          return { status: 201, body: { ok: true } };
        },
      );
      assert.equal(first.retried, 1);
      assert.equal(listQueue(dir).length, 1);
      assert.equal(listQueue(dir)[0].entry.attempts, 1);

      hostUp = true;
      const second = await processQueue(
        dir,
        async () => resolveHosts({ hosts: ['https://flaky.example'] }),
        async () => ({ status: 201, body: { ok: true } }),
      );
      assert.equal(second.delivered, 1);
      assert.equal(listQueue(dir).length, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('processQueue drops expired entries', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'prime-federation-expire-'));
    try {
      enqueue(dir, 'sha256:expired1', {
        envelope: { av: 'av/mail/v1', to: ['avmail:recip'] },
        expiresAt: new Date(Date.now() - 1000).toISOString(),
        attempts: 0,
      });
      const result = await processQueue(dir, async () => resolveHosts({ hosts: ['https://up.example'] }));
      assert.equal(result.dropped, 1);
      assert.equal(listQueue(dir).length, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rotateMailbox + verifyRotationChain validates multi-generation rotation', () => {
    const kp1 = keygen();
    const c1 = signMailboxContract(
      {
        av: 'av/mailbox/v1',
        address: deriveAddress(kp1.publicKey, 1),
        owner_key: kp1.publicKey,
        hosts: ['https://h1.example'],
        generation: 1,
        policy: { accept: 'open', receipt: 'optional' },
      },
      kp1.privateKey,
    );

    const kp2 = keygen();
    const c2 = rotateMailbox(c1, kp2, { hosts: ['https://h2.example'] });
    assert.equal(c2.generation, 2);
    assert.equal(c2.prev, c1.address);
    assert.notEqual(c2.address, c1.address);

    const kp3 = keygen();
    const c3 = rotateMailbox(c2, kp3);
    assert.equal(c3.generation, 3);
    assert.equal(c3.prev, c2.address);

    assert.deepEqual(verifyRotationChain([c3, c2, c1]), { valid: true });
  });

  it('verifyRotationChain rejects tampered prev pointer and empty chain', () => {
    assert.equal(verifyRotationChain([]).valid, false);

    const kp1 = keygen();
    const c1 = signMailboxContract(
      {
        av: 'av/mailbox/v1',
        address: deriveAddress(kp1.publicKey, 1),
        owner_key: kp1.publicKey,
        hosts: ['https://h1.example'],
        generation: 1,
        policy: { accept: 'open', receipt: 'optional' },
      },
      kp1.privateKey,
    );
    const kp2 = keygen();
    const c2 = rotateMailbox(c1, kp2);

    // Wrong prev pointer (points to itself instead of c1)
    const kp3 = keygen();
    const c3 = rotateMailbox(c2, kp3);
    const res = verifyRotationChain([c3, c1]);
    assert.equal(res.valid, false);
  });
});
