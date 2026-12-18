import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { createPrimeServer } from '../src/server.ts';
import { keygen } from '../src/mail/identity.ts';
import { buildMailboxContract, deriveAddress } from '../src/mail/address.ts';
import { signMailboxContract } from '../src/mail/identity.ts';
import { signMailEnvelope } from '../src/mail/message.ts';
import { getPolicy, decidePolicy } from '../src/mail/policy.ts';

async function startServer(): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const dir = mkdtempSync(join(tmpdir(), 'prime-policy-'));
  const instance = await createPrimeServer({ dataDir: dir, tls: false });
  await new Promise<void>((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    url: baseUrl,
    close: async () => {
      await instance.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function fetchJson(url: string, init?: RequestInit): Promise<{ status: number; body: unknown }> {
  const res = await fetch(url, init);
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  return { status: res.status, body };
}

function buildSignedEnvelope(
  fromKey: string,
  fromPrivateKey: string,
  to: string,
): { envelope: Record<string, unknown> } {
  const envelope = {
    av: 'av/mail/v1' as const,
    from: fromKey,
    to: [to],
    thread: undefined,
    created: '2026-12-17T00:00:00Z',
    expires: '2027-12-17T00:00:00Z',
    subject_ct: 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    body: { alg: 'x25519', ref: 'sha256:deadbeef', size: 32 },
    attachments: [],
    policy: { receipt: 'optional' as const },
    sig: { alg: 'ed25519', key: fromKey, value: 'placeholder' },
  };
  const signed = signMailEnvelope(envelope, fromPrivateKey);
  return { envelope: signed as Record<string, unknown> };
}

function bootstrapMailbox(
  url: string,
  pair: ReturnType<typeof keygen>,
  generation: number,
  accept: 'allowlist' | 'request' | 'stamp' | 'open',
): { address: string; contract: unknown } {
  const address = deriveAddress(pair.publicKey, generation);
  const contract = buildMailboxContract({
    ownerKey: pair.publicKey,
    generation,
    hosts: ['https://mail.example'],
    encryptionKey: 'x25519:abcd',
    policy: { accept, receipt: 'optional' },
    created: '2026-12-17T00:00:00Z',
    expires: '2027-12-17T00:00:00Z',
    sig: { alg: 'ed25519', key: pair.publicKey, value: 'placeholder' },
  });
  const signed = signMailboxContract(contract, pair.privateKey);
  return { address, contract: signed };
}

describe('local mailbox policy (E5)', () => {
  it('getPolicy extracts accept and receipt from contract', () => {
    const contract = {
      av: 'av/mailbox/v1',
      address: 'avmail:test',
      owner_key: 'key',
      generation: 1,
      hosts: ['https://mail.example'],
      encryption_key: 'enc',
      policy: { accept: 'allowlist', receipt: 'required' },
      created: '2026-12-17T00:00:00Z',
      expires: '2027-12-17T00:00:00Z',
      sig: { alg: 'ed25519', key: 'key', value: 'sig' },
    };
    const policy = getPolicy(contract as Record<string, unknown>);
    assert.equal(policy.accept, 'allowlist');
    assert.equal(policy.receipt, 'required');
  });

  it('decidePolicy: open accepts all', () => {
    const { allowed, bounce } = decidePolicy(
      { accept: 'open', receipt: 'optional' },
      'avmail:sender',
      false,
      false,
      false,
    );
    assert.equal(allowed, true);
    assert.equal(bounce, false);
  });

  it('decidePolicy: allowlist rejects non-listed sender', () => {
    const { allowed, bounce } = decidePolicy(
      { accept: 'allowlist', receipt: 'optional' },
      'avmail:sender',
      false,
      false,
      false,
    );
    assert.equal(allowed, false);
    assert.equal(bounce, false); // no backscatter
  });

  it('decidePolicy: allowlist accepts listed sender', () => {
    const { allowed } = decidePolicy(
      { accept: 'allowlist', receipt: 'optional' },
      'avmail:sender',
      true,
      false,
      false,
    );
    assert.equal(allowed, true);
  });

  it('decidePolicy: request rejects without approved introduction', () => {
    const { allowed, bounce } = decidePolicy(
      { accept: 'request', receipt: 'optional' },
      'avmail:sender',
      false,
      false,
      false,
    );
    assert.equal(allowed, false);
    assert.equal(bounce, false);
  });

  it('decidePolicy: request accepts with approved introduction', () => {
    const { allowed } = decidePolicy(
      { accept: 'request', receipt: 'optional' },
      'avmail:sender',
      false,
      false,
      true,
    );
    assert.equal(allowed, true);
  });

  it('decidePolicy: stamp rejects without valid stamp', () => {
    const { allowed, bounce } = decidePolicy(
      { accept: 'stamp', receipt: 'optional' },
      'avmail:sender',
      false,
      false,
      false,
    );
    assert.equal(allowed, false);
    assert.equal(bounce, false);
  });

  it('decidePolicy: stamp accepts with valid stamp', () => {
    const { allowed } = decidePolicy(
      { accept: 'stamp', receipt: 'optional' },
      'avmail:sender',
      false,
      true,
      false,
    );
    assert.equal(allowed, true);
  });

  it('POST /avmail/relay: open policy accepts valid envelope', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1, 'open');
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(res.status, 200);
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: allowlist policy rejects unknown sender', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1, 'allowlist');
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: request policy rejects without approved introduction', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1, 'request');
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: stamp policy rejects without valid stamp', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1, 'stamp');
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });
});
