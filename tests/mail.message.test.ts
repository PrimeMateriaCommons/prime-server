import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sign as cryptoSign } from 'node:crypto';
import { createPrimeServer } from '../src/server.ts';
import { keygen } from '../src/mail/identity.ts';
import { buildMailboxContract, deriveAddress } from '../src/mail/address.ts';
import { signMailboxContract } from '../src/mail/identity.ts';
import { signMailEnvelope } from '../src/mail/message.ts';
import { signRecipientReceipt } from '../src/mail/receipt.ts';

async function startServer(): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const dir = mkdtempSync(join(tmpdir(), 'prime-message-'));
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

function bootstrapMailbox(url: string, pair: ReturnType<typeof keygen>, generation: number) {
  const address = deriveAddress(pair.publicKey, generation);
  const contract = buildMailboxContract({
    ownerKey: pair.publicKey,
    generation,
    hosts: ['https://mail.example'],
    encryptionKey: 'x25519:abcd',
    policy: { accept: 'open', receipt: 'optional' },
    created: '2026-12-17T00:00:00Z',
    expires: '2027-12-17T00:00:00Z',
    sig: { alg: 'ed25519', key: pair.publicKey, value: 'placeholder' },
  });
  const signed = signMailboxContract(contract, pair.privateKey);
  return { address, contract: signed };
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

describe('messages & receipts (E3)', () => {
  it('POST /avmail/relay: valid envelope → delivered + GET returns same envelope', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);

      // Bootstrap recipient mailbox contract
      const putRes = await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });
      assert.equal(putRes.status, 201);

      // Build and relay a signed envelope
      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const relayRes = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(relayRes.status, 200);
      const relayBody = relayRes.body as { status: string; message: string; receipt: unknown };
      assert.equal(relayBody.status, 'delivered');
      assert.equal(typeof relayBody.message, 'string');
      assert.equal(relayBody.message.startsWith('sha256:'), true);

      // GET the message back
      const getRes = await fetchJson(`${url}/avmail/message/${relayBody.message}`);
      assert.equal(getRes.status, 200);
      const fetched = getRes.body as { av: string; from: string; to: string[] };
      assert.equal(fetched.av, 'av/mail/v1');
      assert.equal(fetched.from, sender.publicKey);
      assert.deepEqual(fetched.to, [recipientAddress]);
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: duplicate id → idempotent, returns existing receipt', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const first = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(first.status, 200);

      const second = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(second.status, 200);
      const secondBody = second.body as { status: string };
      assert.equal(secondBody.status, 'duplicate');
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: unknown recipient → 404', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, 'avmail:nonexistent');
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(res.status, 404);
    } finally {
      await close();
    }
  });

  it('POST /avmail/relay: tampered signature → 403', async () => {
    const { url, close } = await startServer();
    try {
      const sender = keygen();
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const tampered = { ...envelope, sig: { ...envelope.sig, value: 'AAAA' } };
      const res = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tampered),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('GET /avmail/message/{id}: unknown id → 404', async () => {
    const { url, close } = await startServer();
    try {
      const res = await fetchJson(`${url}/avmail/message/sha256:0000000000000000000000000000000000000000000000000000000000000000`);
      assert.equal(res.status, 404);
    } finally {
      await close();
    }
  });

  it('POST /avmail/receipt: valid recipient receipt → 200', async () => {
    const { url, close } = await startServer();
    try {
      const recipient = keygen();
      const sender = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const { envelope } = buildSignedEnvelope(sender.publicKey, sender.privateKey, recipientAddress);
      const relayRes = await fetchJson(`${url}/avmail/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      assert.equal(relayRes.status, 200);
      const messageId = (relayRes.body as { message: string }).message;

      // Recipient submits signed receipt
      const receipt = {
        av: 'av/mail-receipt/v1',
        message: messageId,
        recipient: recipientAddress,
        received_at: new Date().toISOString(),
        sig: { alg: 'ed25519', key: recipient.publicKey, value: 'placeholder' },
      };
      const signedReceipt = signRecipientReceipt(receipt, recipient.privateKey);
      const receiptRes = await fetchJson(`${url}/avmail/receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signedReceipt),
      });
      assert.equal(receiptRes.status, 200);
      const receiptBody = receiptRes.body as { status: string };
      assert.equal(receiptBody.status, 'received');
    } finally {
      await close();
    }
  });

  it('POST /avmail/receipt: invalid signature → 403', async () => {
    const { url, close } = await startServer();
    try {
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const receipt = {
        av: 'av/mail-receipt/v1',
        message: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
        recipient: recipientAddress,
        received_at: new Date().toISOString(),
        sig: { alg: 'ed25519', key: recipient.publicKey, value: 'AAAA' },
      };
      const res = await fetchJson(`${url}/avmail/receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(receipt),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('POST /avmail/receipt: unknown message → 404', async () => {
    const { url, close } = await startServer();
    try {
      const recipient = keygen();
      const { address: recipientAddress, contract } = bootstrapMailbox(url, recipient, 1);
      await fetchJson(`${url}/avmail/mailbox/${recipientAddress}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });

      const receipt = {
        av: 'av/mail-receipt/v1',
        message: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
        recipient: recipientAddress,
        received_at: new Date().toISOString(),
        sig: { alg: 'ed25519', key: recipient.publicKey, value: 'placeholder' },
      };
      const signedReceipt = signRecipientReceipt(receipt, recipient.privateKey);
      const res = await fetchJson(`${url}/avmail/receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signedReceipt),
      });
      assert.equal(res.status, 404);
    } finally {
      await close();
    }
  });
});
