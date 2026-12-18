import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { createPrimeServer } from '../src/server.ts';
import { keygen, signMailboxContract } from '../src/mail/identity.ts';
import { buildMailboxContract, deriveAddress } from '../src/mail/address.ts';

async function startServer(): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const dir = mkdtempSync(join(tmpdir(), 'prime-mailbox-'));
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

function signChallenge(
  privateKeyBase64: string,
  nonce: string,
  address: string,
  timestamp: string,
): string {
  const payload = JSON.stringify({ nonce, address, timestamp });
  const privateKey = createPrivateKey({
    key: Buffer.from(privateKeyBase64, 'base64'),
    type: 'pkcs8',
    format: 'der',
  });
  const sig = cryptoSign(null, Buffer.from(payload, 'utf8'), privateKey);
  return Buffer.from(sig).toString('base64');
}

function buildSignedMailbox(
  ownerKey: string,
  privateKeyDer: string,
  generation: number,
): { contract: unknown } {
  const contract = buildMailboxContract({
    ownerKey,
    generation,
    hosts: ['https://mail.example'],
    encryptionKey: 'x25519:abcd',
    policy: { accept: 'allowlist', receipt: 'required' },
    created: '2026-12-17T00:00:00Z',
    expires: '2027-12-17T00:00:00Z',
    sig: { alg: 'ed25519', key: ownerKey, value: 'placeholder' },
  });
  const signed = signMailboxContract(contract, privateKeyDer);
  return { contract: signed };
}

describe('mailbox host & inbox authentication', () => {
  it('issues a nonce for an address', async () => {
    const { url, close } = await startServer();
    try {
      const res = await fetchJson(`${url}/avmail/auth/nonce?address=avmail:AAAA`, {
        method: 'POST',
      });
      assert.equal(res.status, 200);
      const body = res.body as { nonce: string; address: string; ttl_ms: number };
      assert.equal(body.address, 'avmail:AAAA');
      assert.equal(typeof body.nonce, 'string');
      assert.equal(body.ttl_ms, 300000);
    } finally {
      await close();
    }
  });

  it('rejects nonce request for non-avmail address', async () => {
    const { url, close } = await startServer();
    try {
      const res = await fetchJson(`${url}/avmail/auth/nonce?address=not-avmail`, {
        method: 'POST',
      });
      assert.equal(res.status, 400);
    } finally {
      await close();
    }
  });

  it('full auth flow: nonce → signed challenge → session → publish → fetch', async () => {
    const { url, close } = await startServer();
    try {
      const pair = keygen();
      const address = deriveAddress(pair.publicKey, 1);
      const { contract } = buildSignedMailbox(pair.publicKey, pair.privateKey, 1);

      // 1. Get nonce
      const nonceRes = await fetchJson(`${url}/avmail/auth/nonce?address=${address}`, {
        method: 'POST',
      });
      assert.equal(nonceRes.status, 200);
      const nonce = (nonceRes.body as { nonce: string }).nonce;

      // 2. Sign challenge
      const timestamp = new Date().toISOString();
      const signature = signChallenge(pair.privateKey, nonce, address, timestamp);

      // 3. Create session (bootstrap: no contract exists yet; key possession via publicKey+generation)
      const sessionRes = await fetchJson(`${url}/avmail/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address, signature, nonce, timestamp, publicKey: pair.publicKey, generation: 1 }),
      });
      assert.equal(sessionRes.status, 200);
      const token = (sessionRes.body as { token: string }).token;
      assert.equal(typeof token, 'string');

      // 4. Publish mailbox contract (session-gated)
      const putRes = await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(contract),
      });
      assert.equal(putRes.status, 201);

      // 5. Public fetch
      const getRes = await fetchJson(`${url}/avmail/mailbox/${address}`);
      assert.equal(getRes.status, 200);
      const fetched = getRes.body as { av: string; address: string };
      assert.equal(fetched.av, 'av/mailbox/v1');
      assert.equal(fetched.address, address);
    } finally {
      await close();
    }
  });

  it('PUT mailbox without session for new address → 201 (bootstrap)', async () => {
    const { url, close } = await startServer();
    try {
      const pair = keygen();
      const address = deriveAddress(pair.publicKey, 1);
      const { contract } = buildSignedMailbox(pair.publicKey, pair.privateKey, 1);

      const res = await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });
      assert.equal(res.status, 201);
    } finally {
      await close();
    }
  });

  it('PUT mailbox without session for existing address → 401', async () => {
    const { url, close } = await startServer();
    try {
      const pair = keygen();
      const address = deriveAddress(pair.publicKey, 1);
      const { contract } = buildSignedMailbox(pair.publicKey, pair.privateKey, 1);

      // Bootstrap publish first
      const first = await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });
      assert.equal(first.status, 201);

      // Update without session → 401
      const res = await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contract),
      });
      assert.equal(res.status, 401);
    } finally {
      await close();
    }
  });

  it('PUT mailbox with tampered signature → 403', async () => {
    const { url, close } = await startServer();
    try {
      const pair = keygen();
      const address = deriveAddress(pair.publicKey, 1);
      const { contract } = buildSignedMailbox(pair.publicKey, pair.privateKey, 1);

      // Bootstrap: create session then publish valid contract
      const nonceRes = await fetchJson(`${url}/avmail/auth/nonce?address=${address}`, {
        method: 'POST',
      });
      const nonce = (nonceRes.body as { nonce: string }).nonce;
      const timestamp = new Date().toISOString();
      const signature = signChallenge(pair.privateKey, nonce, address, timestamp);
      const sessionRes = await fetchJson(`${url}/avmail/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address, signature, nonce, timestamp, publicKey: pair.publicKey, generation: 1 }),
      });
      assert.equal(sessionRes.status, 200);
      const token = (sessionRes.body as { token: string }).token;

      // Publish valid contract first
      await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(contract),
      });

      // Now tamper and update (session required for update)
      const sig = (contract as Record<string, unknown>).sig as Record<string, unknown>;
      const tampered = { ...contract, sig: { ...sig, value: 'AAAA' } };
      const res = await fetchJson(`${url}/avmail/mailbox/${address}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(tampered),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('PUT mailbox with session bound to a different address → 403', async () => {
    const { url, close } = await startServer();
    try {
      const pairA = keygen();
      const addressA = deriveAddress(pairA.publicKey, 1);
      const pairB = keygen();
      const addressB = deriveAddress(pairB.publicKey, 1);

      // Bootstrap publish for addressA
      const { contract: contractA } = buildSignedMailbox(pairA.publicKey, pairA.privateKey, 1);
      const putResA = await fetchJson(`${url}/avmail/mailbox/${addressA}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contractA),
      });
      assert.equal(putResA.status, 201);

      // Session bound to addressB
      const nonceResB = await fetchJson(`${url}/avmail/auth/nonce?address=${addressB}`, {
        method: 'POST',
      });
      const nonceB = (nonceResB.body as { nonce: string }).nonce;
      const timestampB = new Date().toISOString();
      const signatureB = signChallenge(pairB.privateKey, nonceB, addressB, timestampB);
      const sessionResB = await fetchJson(`${url}/avmail/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address: addressB, signature: signatureB, nonce: nonceB, timestamp: timestampB, publicKey: pairB.publicKey, generation: 1 }),
      });
      const tokenB = (sessionResB.body as { token: string }).token;

      // PUT contract for addressA using session bound to addressB → address mismatch
      const res = await fetchJson(`${url}/avmail/mailbox/${addressA}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tokenB}`,
        },
        body: JSON.stringify(contractA),
      });
      assert.equal(res.status, 403);
    } finally {
      await close();
    }
  });

  it('GET unknown mailbox → 404', async () => {
    const { url, close } = await startServer();
    try {
      const res = await fetchJson(`${url}/avmail/mailbox/avmail:nonexistent`);
      assert.equal(res.status, 404);
    } finally {
      await close();
    }
  });

  it('nonce is single-use: reuse → session rejected', async () => {
    const { url, close } = await startServer();
    try {
      const pair = keygen();
      const address = deriveAddress(pair.publicKey, 1);
      const nonceRes = await fetchJson(`${url}/avmail/auth/nonce?address=${address}`, {
        method: 'POST',
      });
      const nonce = (nonceRes.body as { nonce: string }).nonce;
      const timestamp = new Date().toISOString();
      const signature = signChallenge(pair.privateKey, nonce, address, timestamp);

      // First use succeeds
      const first = await fetchJson(`${url}/avmail/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address, signature, nonce, timestamp, publicKey: pair.publicKey, generation: 1 }),
      });
      assert.equal(first.status, 200);

      // Second use with same nonce → rejected
      const second = await fetchJson(`${url}/avmail/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address, signature, nonce, timestamp, publicKey: pair.publicKey, generation: 1 }),
      });
      assert.equal(second.status, 401);
    } finally {
      await close();
    }
  });
});
