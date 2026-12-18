import assert from 'node:assert/strict';
import { describe, it, before, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPrimeServer } from '../src/server.ts';

describe('WASM UI/UX shell (U0)', () => {
  let dataDir: string;
  let server: Awaited<ReturnType<typeof createPrimeServer>>;
  let baseUrl: string;

  before(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'prime-ui-u0-'));
    server = await createPrimeServer({ dataDir, tls: false });
    await new Promise<void>((resolve) => server.server.listen(0, '127.0.0.1', resolve));
    const addr = server.server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await server.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it('serves /ui with HTML and strict CSP', async () => {
    const res = await fetch(`${baseUrl}/ui`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/html/);
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'self'/);
    const html = await res.text();
    assert.match(html, /prime_server_ui\.wasm/);
  });

  it('serves /ui/prime_server_ui.wasm with application/wasm and valid WASM magic', async () => {
    const res = await fetch(`${baseUrl}/ui/prime_server_ui.wasm`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/wasm');
    const buf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual(buf.subarray(0, 4), Buffer.from([0x00, 0x61, 0x73, 0x6d]));
  });

  it('serves /ui/keycustody.js with application/javascript and strict CSP', async () => {
    const res = await fetch(`${baseUrl}/ui/keycustody.js`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /application\/javascript/);
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'self'/);
    const js = await res.text();
    assert.match(js, /generateAndStoreKeyPair/);
    assert.match(js, /authenticateMailbox/);
  });

  it('serves /ui/mailclient.js with application/javascript and strict CSP', async () => {
    const res = await fetch(`${baseUrl}/ui/mailclient.js`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /application\/javascript/);
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'self'/);
    const js = await res.text();
    assert.match(js, /fetchInbox/);
    assert.match(js, /sendMailEnvelope/);
    assert.match(js, /EGRESS_REFUSED_PROCESSING_ONLY/);
  });

  it('serves /ui/console.js with application/javascript and strict CSP', async () => {
    const res = await fetch(`${baseUrl}/ui/console.js`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /application\/javascript/);
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'self'/);
    const js = await res.text();
    assert.match(js, /fetchDag/);
    assert.match(js, /fetchMailHealth/);
    assert.match(js, /fetchDomains/);
  });

  it('serves PWA /ui/manifest.json and /ui/sw.js', async () => {
    const mRes = await fetch(`${baseUrl}/ui/manifest.json`);
    assert.equal(mRes.status, 200);
    assert.match(mRes.headers.get('content-type') ?? '', /application\/manifest\+json/);
    const swRes = await fetch(`${baseUrl}/ui/sw.js`);
    assert.equal(swRes.status, 200);
    assert.match(swRes.headers.get('content-type') ?? '', /application\/javascript/);
  });

  it('sendMailEnvelope throws EGRESS_REFUSED_PROCESSING_ONLY when not declassified', async () => {
    const { sendMailEnvelope } = await import('../dist/ui/mailclient.js');
    await assert.rejects(() => sendMailEnvelope({}, false), /EGRESS_REFUSED_PROCESSING_ONLY/);
  });
});
