import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { startAvDnsServer } from '../src/dns/av_dns.ts';
import { gateDecide, runWasmBounded } from '../src/runtime/av_resolver.ts';
import { createPrimeServer } from '../src/server.ts';
import { LocalAnchor } from '../src/trust/anchor.ts';

// Minimal valid WASM module exporting `add(i32, i32) -> i32`
const ADD_WASM_BASE64 = 'AGFzbQEAAAABBwFgAn9/AX8DAgEABwcBA2FkZAAACgkBBwAgACABags=';
// Minimal valid WASM module exporting `spin()` with an infinite loop: (loop (br 0))
const LOOP_WASM_BASE64 = Buffer.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
]).toString('base64');

test('LocalAnchor issues offline .av certificate and rejects non-.av domains', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'prime-anchor-'));
  try {
    const anchor = new LocalAnchor(dir);
    const creds = await anchor.issueCert('myapp.av');
    assert.equal(creds.domain, 'myapp.av');
    assert.equal(creds.anchorType, 'local');
    assert.ok(creds.cert.includes('BEGIN CERTIFICATE'));
    assert.ok(creds.key.includes('BEGIN PRIVATE KEY'));

    await assert.rejects(() => anchor.issueCert('example.com'), /only issues certificates for \.av/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('PrimeServer enforces botBudget, executes WASM .holo, and signs Six-Field PWEH witness', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'prime-server-'));
  const instance = await createPrimeServer({ dataDir: dir, tls: false });

  await new Promise<void>((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Health check includes botBudgetManifest
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as {
      status: string;
      botBudgetManifest: { substrate: string; botBudget: string };
      domains: string[];
    };
    assert.equal(health.status, 'ok');
    assert.equal(health.botBudgetManifest.substrate, 'nodejs');
    assert.equal(health.botBudgetManifest.botBudget, 'high');

    // 2. Refuse pure WASM/PIRTM artifact (botBudget=0) on high-budget Node host
    const zeroBudgetRes = await fetch(`${baseUrl}/av/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'pure-wasm',
        domain: 'pure.av',
        lipschitzBound: 0.25,
        coneVerified: true,
        botBudget: 0,
        entrypoint: 'add',
        payload: {},
      }),
    });
    assert.equal(zeroBudgetRes.status, 400);

    // 3. Register and execute real WASM .holo artifact
    const wasmReg = await fetch(`${baseUrl}/av/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'holo-wasm-add',
        domain: 'calc.av',
        lipschitzBound: 0.5,
        coneVerified: true,
        entrypoint: 'add',
        wasmBase64: ADD_WASM_BASE64,
        payload: {},
      }),
    });
    assert.equal(wasmReg.status, 201);

    const execRes = await fetch(`${baseUrl}/av/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'calc.av', input: { args: [19, 23] } }),
    });
    assert.equal(execRes.status, 200);
    const execData = (await execRes.json()) as {
      executionMode: string;
      output: { wasmResult: number };
      witness: {
        witness: {
          transform_id: string;
          verification_hash: string;
          resonance_status: string;
        };
      };
    };
    assert.equal(execData.executionMode, 'wasm');
    assert.equal(execData.output.wasmResult, 42);
    assert.equal(execData.witness.witness.transform_id, 'holo-wasm-add');
    assert.ok(execData.witness.witness.verification_hash.length === 128); // ed25519 64-byte hex

    // 4. Verify Merkle DAG + ed25519 signature integrity
    const dagRes = await fetch(`${baseUrl}/dag`);
    assert.equal(dagRes.status, 200);
    const dagData = (await dagRes.json()) as { size: number; integrityValid: boolean };
    assert.equal(dagData.size, 1);
    assert.equal(dagData.integrityValid, true);
  } finally {
    await instance.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('AvDnsServer resolves *.av A-record queries to 127.0.0.1', async () => {
  const dns = await startAvDnsServer({ port: 0 });
  const client = createSocket('udp4');

  // DNS query for `myapp.av` (Type A, Class IN)
  const query = Buffer.from([
    0x12, 0x34, // ID
    0x01, 0x00, // Standard query
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x6d, 0x79, 0x61, 0x70, 0x70, // "myapp"
    0x02, 0x61, 0x76, // "av"
    0x00, // root
    0x00, 0x01, // QTYPE A
    0x00, 0x01, // QCLASS IN
  ]);

  try {
    const reply = await new Promise<Buffer>((resolve, reject) => {
      client.once('message', resolve);
      client.once('error', reject);
      client.send(query, dns.port, '127.0.0.1');
    });

    assert.equal(reply.readUInt16BE(0), 0x1234);
    assert.equal(reply.readUInt16BE(6), 1); // ANCOUNT = 1
    // Last 4 bytes are 127.0.0.1
    assert.deepEqual(Array.from(reply.subarray(reply.length - 4)), [127, 0, 0, 1]);
  } finally {
    client.close();
    await dns.close();
  }
});

test('AvDnsServer returns NOERROR with 0 answers for *.av AAAA queries', async () => {
  const dns = await startAvDnsServer({ port: 0 });
  const client = createSocket('udp4');

  // DNS query for `myapp.av` (Type AAAA = 28, Class IN)
  const query = Buffer.from([
    0xab, 0xcd,
    0x01, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x6d, 0x79, 0x61, 0x70, 0x70,
    0x02, 0x61, 0x76,
    0x00,
    0x00, 0x1c, // QTYPE AAAA (28)
    0x00, 0x01,
  ]);

  try {
    const reply = await new Promise<Buffer>((resolve, reject) => {
      client.once('message', resolve);
      client.once('error', reject);
      client.send(query, dns.port, '127.0.0.1');
    });

    assert.equal(reply.readUInt16BE(0), 0xabcd);
    assert.equal(reply.readUInt16BE(2) & 0x000f, 0); // RCODE = NOERROR (0)
    assert.equal(reply.readUInt16BE(6), 0); // ANCOUNT = 0
  } finally {
    client.close();
    await dns.close();
  }
});

test('gateDecide is fail-closed when GATE_DECIDE_BIN is configured but missing', async () => {
  const prev = process.env.GATE_DECIDE_BIN;
  process.env.GATE_DECIDE_BIN = '/nonexistent/gate-decide-bin';
  try {
    const decision = await gateDecide({
      id: 'test-holo',
      domain: 'test.av',
      lipschitzBound: 0.5,
      coneVerified: true,
      entrypoint: 'main',
      payload: {},
    });
    assert.equal(decision.allowed, false);
    assert.equal(decision.gateSource, 'rust-gate-decide');
    assert.ok(decision.reason.startsWith('HALT:'));
  } finally {
    if (prev === undefined) delete process.env.GATE_DECIDE_BIN;
    else process.env.GATE_DECIDE_BIN = prev;
  }
});

test('runWasmBounded halts infinite-loop WASM modules on timeout', async () => {
  await assert.rejects(
    () => runWasmBounded(LOOP_WASM_BASE64, 'spin', [], 50),
    /HALT: WASM execution exceeded 50ms timeout/,
  );
});

test('End-to-end HTTPS .av request succeeds with LocalAnchor Root CA and grows PWEH DAG', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'prime-tls-e2e-'));
  const instance = await createPrimeServer({ dataDir: dir, tls: true, defaultDomain: 'myapp.av' });

  await new Promise<void>((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  assert.ok(addr && typeof addr === 'object');
  const ca = readFileSync(instance.anchor.getRootCaPath(), 'utf8');

  try {
    const resBody = await new Promise<string>((resolve, reject) => {
      const req = httpsRequest(
        {
          hostname: '127.0.0.1',
          port: addr.port,
          path: '/av/execute',
          method: 'POST',
          ca,
          servername: 'myapp.av',
          headers: {
            Host: 'myapp.av',
            'Content-Type': 'application/json',
          },
        },
        (res) => {
          assert.equal(res.statusCode, 200);
          const chunks: Buffer[] = [];
          res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        },
      );
      req.on('error', reject);
      req.write(JSON.stringify({ domain: 'myapp.av', input: { hello: 'sovereign' } }));
      req.end();
    });

    const parsed = JSON.parse(resBody) as { domain: string };
    assert.equal(parsed.domain, 'myapp.av');
    assert.equal(instance.dag.size, 1);
    assert.equal(instance.dag.verifyIntegrity(), true);
  } finally {
    await instance.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
