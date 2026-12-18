import assert from 'node:assert/strict';
import { describe, it, before, after } from 'node:test';
import { mkdtempSync, rmSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createPrimeServer } from '../src/server.ts';
import { GatewayTrust } from '../src/trust/gateway.ts';

describe('declared gateway boundary (E8)', () => {
  let dataDir: string;
  let server: Awaited<ReturnType<typeof createPrimeServer>>;
  let baseUrl: string;
  let gatewayId = 'smtp-gw-1';
  let privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'];
  let prevValidatorEnv: string | undefined;

  before(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'prime-gateway-e8-'));
    prevValidatorEnv = process.env.AV_SCHEMA_VALIDATE;
    process.env.AV_SCHEMA_VALIDATE = '/bin/true';

    const kp = generateKeyPairSync('ed25519');
    privateKey = kp.privateKey;
    const pubPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    // Register gateway in GatewayTrust store
    const trust = new GatewayTrust(join(dataDir, 'gateway-trust'));
    trust.pin({ id: gatewayId, publicKeyPem: pubPem, botBudget: 10 });

    const instance = await createPrimeServer({
      dataDir,
      tls: false,
    });
    await new Promise<void>((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    const addr = instance.server.address();
    assert.ok(addr && typeof addr === 'object');
    server = instance;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (prevValidatorEnv === undefined) {
      delete process.env.AV_SCHEMA_VALIDATE;
    } else {
      process.env.AV_SCHEMA_VALIDATE = prevValidatorEnv;
    }
    await server.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  function signPayload(av: string): string {
    return sign(null, Buffer.from(av, 'utf8'), privateKey).toString('base64');
  }

  it('delivers valid gateway-signed message to inbox/ and rejects duplicate digest with 409', async () => {
    const av = JSON.stringify({ meta: { via: gatewayId, bot_budget: 5 }, body: 'hello e8' });
    const sig = signPayload(av);

    const res1 = await fetch(`${baseUrl}/api/mail/deliver`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gateway_id: gatewayId, signature: sig, av }),
    });
    assert.equal(res1.status, 200, await res1.clone().text());
    const body1 = (await res1.json()) as { status: string; digest: string };
    assert.equal(body1.status, 'delivered');
    assert.ok(body1.digest.startsWith('sha256:'));
    const hex = body1.digest.slice('sha256:'.length);
    assert.equal(existsSync(join(dataDir, 'mail', 'inbox', `${hex}.av`)), true);

    // Duplicate digest → 409
    const res2 = await fetch(`${baseUrl}/api/mail/deliver`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gateway_id: gatewayId, signature: sig, av }),
    });
    assert.equal(res2.status, 409);
  });

  it('rejects missing or invalid signature with 403', async () => {
    const av = JSON.stringify({ meta: { via: gatewayId, bot_budget: 1 }, body: 'bad sig' });
    const res = await fetch(`${baseUrl}/api/mail/deliver`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gateway_id: gatewayId, signature: 'invalid-sig', av }),
    });
    assert.equal(res.status, 403);
  });

  it('rejects bot_budget > 10 with 403', async () => {
    const av = JSON.stringify({ meta: { via: gatewayId, bot_budget: 11 }, body: 'over budget' });
    const sig = signPayload(av);
    const res = await fetch(`${baseUrl}/api/mail/deliver`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gateway_id: gatewayId, signature: sig, av }),
    });
    assert.equal(res.status, 403);
  });

  it('rejects revoked gateway key with 403', async () => {
    const kp2 = generateKeyPairSync('ed25519');
    const revokedId = 'smtp-gw-revoked';
    const trust = new GatewayTrust(join(dataDir, 'gateway-trust'));
    trust.pin({
      id: revokedId,
      publicKeyPem: kp2.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      botBudget: 10,
    });
    writeFileSync(
      join(dataDir, 'gateway-trust', 'gateway-revocations.json'),
      JSON.stringify([{ gatewayId: revokedId, revokedAt: new Date().toISOString(), reason: 'test' }]),
    );

    const av = JSON.stringify({ meta: { via: revokedId, bot_budget: 1 }, body: 'revoked' });
    const sig = sign(null, Buffer.from(av, 'utf8'), kp2.privateKey).toString('base64');
    const res = await fetch(`${baseUrl}/api/mail/deliver`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gateway_id: revokedId, signature: sig, av }),
    });
    assert.equal(res.status, 403);
  });
});
