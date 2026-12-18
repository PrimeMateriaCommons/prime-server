import { createHash } from 'node:crypto';
import { runToolchainAv } from './runtime/binaryExtractor.ts';
import { ChainTrustAnchor } from './trust/chainAnchor.ts';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { join } from 'node:path';
import { MerkleDag } from './pweh/witness.ts';
import { AvResolver, HOST_BOT_BUDGET_MANIFEST, PirtmRuntime } from './runtime/av_resolver.ts';
import { LocalAnchor } from './trust/anchor.ts';
import { GatewayTrust } from './trust/gateway.ts';
import { failClosedKappaCheck, verifyKappaBundle, isObject, isString } from './trust/mlDsaVerifier.ts';
import { MailboxHost } from './mail/mailbox.ts';
import { verifyAuthChallenge, extractToken } from './mail/auth.ts';
import { validateMailEnvelope, validateMailReceipt } from './mail/schemas.ts';
import { verifyMailboxContract, keygen } from './mail/identity.ts';
import { verifyMailEnvelope, messageId } from './mail/message.ts';
import { signDeliveryReceipt, verifyRecipientReceipt } from './mail/receipt.ts';
import { getPolicy, decidePolicy } from './mail/policy.ts';
async function readJsonBody(req) {
    const chunks = [];
    for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw)
        return {};
    return JSON.parse(raw);
}
function sendJson(res, status, body) {
    const payload = JSON.stringify(body, null, 2);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(payload),
    });
    res.end(payload);
}
export async function createPrimeServer(config) {
    const dag = new MerkleDag(join(config.dataDir, 'witness-dag.jsonl'));
    const resolver = new AvResolver();
    const runtime = new PirtmRuntime(resolver, dag);
    const anchor = new LocalAnchor(config.dataDir);
    const gatewayTrust = new GatewayTrust(join(config.dataDir, 'gateway-trust'));
    const mailboxHost = new MailboxHost({ dataDir: config.dataDir });
    let nodeKey;
    let nodePrivateKey;
    if (process.env.AV_NODE_KEY) {
        nodeKey = process.env.AV_NODE_KEY;
        nodePrivateKey = process.env.AV_NODE_KEY_PRIVATE ?? '';
    }
    else {
        const nodeKeyPair = keygen();
        nodeKey = nodeKeyPair.publicKey;
        nodePrivateKey = nodeKeyPair.privateKey;
    }
    // Register default sovereign .av artifact
    const defaultDomain = config.defaultDomain ?? 'prime.av';
    await resolver.register({
        id: 'holo-prime-materia-v1',
        domain: defaultDomain,
        lipschitzBound: 0.5,
        coneVerified: true,
        entrypoint: 'pirtm_main',
        payload: { name: 'Prime Materia Sovereign Node', version: '0.1.0' },
    });
    const requestHandler = async (req, res) => {
        try {
            const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
            if (req.method === 'GET' && url.pathname === '/health') {
                return sendJson(res, 200, {
                    status: 'ok',
                    mode: 'sovereign',
                    botBudgetManifest: HOST_BOT_BUDGET_MANIFEST,
                    merkleRoot: dag.root,
                    witnessCount: dag.size,
                    domains: resolver.listDomains(),
                });
            }
            if (req.method === 'GET' && url.pathname === '/dag') {
                return sendJson(res, 200, {
                    merkleRoot: dag.root,
                    integrityValid: dag.verifyIntegrity(),
                    size: dag.size,
                    nodes: dag.getAll(),
                });
            }
            if (req.method === 'POST' && url.pathname === '/api/federation/anchor') {
                try {
                    const avRoot = path.resolve(process.cwd(), '../.av');
                    const catalog = JSON.parse(readFileSync(path.join(avRoot, 'artifacts.av'), 'utf8'));
                    const dagRoot = String(catalog.dag_ref?.dag_root ?? catalog.dag_root ?? '');
                    const anchor = new ChainTrustAnchor(process.env.NODE_REGISTRY_ADDRESS ?? '0x0000000000000000000000000000000000000000');
                    const txHash = await anchor.anchorDagRoot(process.env.NODE_ADDRESS ?? '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266', dagRoot);
                    return sendJson(res, 200, { status: 'ANCHORED', txHash, dagRoot });
                }
                catch {
                    return sendJson(res, 503, { error: 'CHAIN_UNAVAILABLE', message: 'Could not reach local Anvil node at 127.0.0.1:8545.' });
                }
            }
            if (req.method === 'GET' && url.pathname.startsWith('/api/federation/verify/')) {
                try {
                    const peerAddr = url.pathname.slice('/api/federation/verify/'.length);
                    const avRoot = path.resolve(process.cwd(), '../.av');
                    const catalog = JSON.parse(readFileSync(path.join(avRoot, 'artifacts.av'), 'utf8'));
                    const localRoot = String(catalog.dag_ref?.dag_root ?? catalog.dag_root ?? '');
                    const anchor = new ChainTrustAnchor(process.env.NODE_REGISTRY_ADDRESS ?? '0x0000000000000000000000000000000000000000');
                    const verified = await anchor.verifyRoot(peerAddr, localRoot);
                    return sendJson(res, 200, { verified, localRoot });
                }
                catch {
                    return sendJson(res, 503, { error: 'CHAIN_UNAVAILABLE' });
                }
            }
            if (req.method === 'POST' && url.pathname === '/api/sqd/generate') {
                try {
                    const scriptPath = path.resolve(process.cwd(), 'scripts', 'generate_q_sqd.py');
                    const output = execFileSync('python3', [scriptPath], { encoding: 'utf8' });
                    const q_sqd = JSON.parse(output);
                    return sendJson(res, 200, { status: 'GENERATED', q_sqd });
                }
                catch (err) {
                    return sendJson(res, 500, { error: 'QISKIT_FAILED', message: String(err) });
                }
            }
            if (req.method === 'GET' && url.pathname === '/api/library') {
                try {
                    const avRoot = path.resolve(process.cwd(), '../.av');
                    const scanDirs = [process.cwd(), avRoot].filter((d) => existsSync(d));
                    const library = [];
                    for (const dir of scanDirs) {
                        for (const file of readdirSync(dir).filter((f) => f.endsWith('.av'))) {
                            const filePath = path.join(dir, file);
                            const content = readFileSync(filePath, 'utf8');
                            const op = content.match(/operator:\s*"([^"]+)"/)?.[1] ?? 'xi_cursor_standard_v1';
                            const lic = content.match(/license:\s*"([^"]+)"/)?.[1] ?? 'Ξ-License';
                            let status = 'LAWFUL';
                            try {
                                execFileSync('av', ['check', '--file', filePath, '--quantum'], { stdio: 'pipe' });
                            }
                            catch (err) {
                                const stderr = err?.stderr?.toString() ?? '';
                                status = stderr.includes('SILENCE_QUANTUM_NOISE')
                                    ? 'QUANTUM_NOISE'
                                    : content.includes('k1netic_c0ntrol')
                                        ? 'CSL_VIOLATION'
                                        : 'LAWFUL';
                            }
                            library.push({
                                id: file,
                                name: file.replace(/\.av$/, ''),
                                size: Buffer.byteLength(content, 'utf8'),
                                operator: op,
                                license: lic,
                                status,
                            });
                        }
                    }
                    return sendJson(res, 200, { library });
                }
                catch (err) {
                    return sendJson(res, 500, { error: 'LIBRARY_READ_FAILED', message: String(err) });
                }
            }
            if (req.method === 'POST' && url.pathname === '/api/library/execute') {
                try {
                    const body = await readJsonBody(req);
                    const channelId = path.basename(String(body.channelId ?? ''));
                    const args = Array.isArray(body.args) ? body.args.map(String) : ['--help'];
                    const filePath = path.join(process.cwd(), channelId);
                    const content = readFileSync(filePath, 'utf8');
                    const b64 = content.match(/binary_base64:\s*"([^"]+)"/)?.[1] ?? '';
                    const pkg = content.match(/package:\s*"([^"]+)"/)?.[1] ?? 'av-tool';
                    const typ = content.match(/type:\s*"([^"]+)"/)?.[1] ?? '';
                    const stdout = await runToolchainAv({ tensors: { binary_base64: b64, type: typ }, meta: { package: pkg } }, args);
                    return sendJson(res, 200, { status: 'EXECUTED', stdout });
                }
                catch (err) {
                    return sendJson(res, 500, { error: 'EXECUTION_FAILED', message: String(err) });
                }
            }
            if (req.method === 'POST' && url.pathname === '/api/attestations') {
                const body = await readJsonBody(req);
                const result = failClosedKappaCheck(body);
                if (!result.allowed) {
                    return sendJson(res, result.status ?? 403, result.body ?? { error: 'UNSIGNED_KAPPA_CHECK' });
                }
                const v = verifyKappaBundle(body);
                const b = isObject(body) && isObject(body.bundle) ? body.bundle : undefined;
                const nc = b && isObject(b.nada_contract) ? b.nada_contract : undefined;
                return sendJson(res, 200, {
                    verified: v.verified,
                    key_id: v.key_id,
                    reason: v.reason,
                    claim_kappa: isString(b?.claim_kappa) ? b.claim_kappa : undefined,
                    theory_kappa: isString(b?.theory_kappa) ? b.theory_kappa : undefined,
                    nada_contract: nc ? {
                        contract: nc.contract ?? undefined,
                        canon: nc.canon ?? undefined,
                    } : undefined,
                });
            }
            if (req.method === 'GET' && url.pathname === '/api/attestations') {
                const avRoot = path.resolve(process.cwd(), '../.av');
                const catalogPath = path.join(avRoot, 'artifacts.av');
                const sigPath = path.join(avRoot, 'artifacts.av.sig');
                const pubPath = path.join(avRoot, 'keys', 'ml-dsa-87-public.pem');
                if (!fs.existsSync(catalogPath)) {
                    return sendJson(res, 404, { error: 'artifacts.av not found' });
                }
                const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
                let verified = false;
                try {
                    const { execFileSync } = await import('node:child_process');
                    execFileSync('openssl', ['pkeyutl', '-verify', '-pubin', '-inkey', pubPath, '-in', catalogPath, '-sigfile', sigPath], { stdio: 'pipe' });
                    verified = true;
                }
                catch {
                    verified = false;
                }
                return sendJson(res, verified ? 200 : 403, {
                    verified,
                    verdict: catalog.verdict ?? 'NOT_EVALUATED',
                    dag_ref: catalog.dag_ref ?? null,
                    catalog,
                });
            }
            // CSL-gated Sovereign Email dropbox (POST /api/mail/deliver)
            if (req.method === 'POST' && url.pathname === '/api/mail/deliver') {
                const body = await readJsonBody(req);
                const gatewayId = String(body.gateway_id ?? '');
                const signature = String(body.signature ?? '');
                const avContent = String(body.av ?? '');
                if (!avContent.trim()) {
                    return sendJson(res, 400, { error: 'Missing email.av payload' });
                }
                // Gateway trust: pinned key + revocation (fail-closed)
                if (!gatewayId || !gatewayTrust.verifyInbound(gatewayId, signature, avContent)) {
                    return sendJson(res, 403, { error: 'UNTRUSTED_GATEWAY' });
                }
                if (gatewayTrust.isRevoked(gatewayId)) {
                    return sendJson(res, 403, { error: 'GATEWAY_REVOKED' });
                }
                // Metadata checks (via / bot_budget)
                let meta = {};
                try {
                    const parsed = JSON.parse(avContent);
                    meta = (parsed.meta && typeof parsed.meta === 'object') ? parsed.meta : {};
                }
                catch { /* treat as raw .av; skip json meta */ }
                const via = String(meta.via ?? '');
                const botBudget = Number(meta.bot_budget ?? 0);
                if (via && via !== gatewayId) {
                    return sendJson(res, 400, { error: 'METADATA_MISMATCH' });
                }
                if (botBudget > 10) {
                    return sendJson(res, 403, { error: 'BOT_BUDGET_EXCEEDED' });
                }
                // Replay protection
                const inboxDir = join(config.dataDir, 'mail', 'inbox');
                mkdirSync(inboxDir, { recursive: true });
                const digest = createHash('sha256').update(avContent, 'utf8').digest('hex');
                if (existsSync(join(inboxDir, `${digest}.av`))) {
                    return sendJson(res, 409, { error: 'REPLAY_DETECTED' });
                }
                const tmpPath = join(inboxDir, `.staging-${digest}.av`);
                writeFileSync(tmpPath, avContent, 'utf8');
                const validatorBin = process.env.AV_SCHEMA_VALIDATE
                    ?? join(process.cwd(), '../prime-forge/crates/target/debug/av-schema-validate');
                try {
                    execFileSync(validatorBin, ['--csl', '--quantum', tmpPath], { stdio: 'pipe' });
                }
                catch (err) {
                    const msg = err && typeof err === 'object' && 'stderr' in err
                        ? String(err.stderr)
                        : 'CSL gate rejected email.av';
                    return sendJson(res, 403, { error: 'CSL gate rejected email.av', detail: msg });
                }
                const finalPath = join(inboxDir, `${digest}.av`);
                writeFileSync(finalPath, avContent, 'utf8');
                return sendJson(res, 200, { status: 'delivered', digest: `sha256:${digest}` });
            }
            // Vault-gated Local Lineage API (/api/domains*)
            if (url.pathname.startsWith('/api/domains')) {
                const expectedSession = process.env.PRIME_VAULT_SESSION ?? 'sovereign-vault-dev';
                const provided = req.headers['x-av-session'];
                if (provided !== expectedSession) {
                    return sendJson(res, 401, { error: 'Unauthorized: valid X-AV-Session required' });
                }
                const domainsDir = join(config.dataDir, 'domains');
                mkdirSync(domainsDir, { recursive: true });
                if (req.method === 'GET' && url.pathname === '/api/domains') {
                    const domains = readdirSync(domainsDir)
                        .filter((f) => f.endsWith('.json'))
                        .map((f) => JSON.parse(readFileSync(join(domainsDir, f), 'utf8')));
                    return sendJson(res, 200, { domains });
                }
                if (req.method === 'POST' && url.pathname === '/api/domains/retract') {
                    const body = await readJsonBody(req);
                    const domain = String(body.domain ?? '');
                    if (!domain.endsWith('.av')) {
                        return sendJson(res, 400, { error: 'Invalid .av domain' });
                    }
                    const manifest = {
                        domain,
                        mode: 'tombstone',
                        tombstone: {
                            reason: String(body.reason ?? 'Local retraction'),
                            timestamp: new Date().toISOString(),
                        },
                    };
                    writeFileSync(join(domainsDir, `${domain}.json`), JSON.stringify(manifest, null, 2));
                    return sendJson(res, 200, manifest);
                }
                if (req.method === 'POST' && url.pathname === '/api/domains/publish') {
                    const body = await readJsonBody(req);
                    const domain = String(body.domain ?? '');
                    if (!domain.endsWith('.av')) {
                        return sendJson(res, 400, { error: 'Invalid .av domain' });
                    }
                    const targetAv = String(body.target_av ?? domain);
                    const avPath = join(process.cwd(), targetAv);
                    if (!existsSync(avPath)) {
                        return sendJson(res, 404, { error: `Target artifact not found: ${targetAv}` });
                    }
                    const validatorBin = process.env.AV_SCHEMA_VALIDATE
                        ?? join(process.cwd(), '../prime-forge/crates/target/debug/av-schema-validate');
                    try {
                        execFileSync(validatorBin, ['--csl', '--quantum', avPath], { stdio: 'pipe' });
                    }
                    catch (err) {
                        const msg = err && typeof err === 'object' && 'stderr' in err
                            ? String(err.stderr)
                            : 'CSL gate rejected artifact';
                        return sendJson(res, 403, { error: 'CSL gate rejected artifact', detail: msg });
                    }
                    const manifest = {
                        domain,
                        mode: String(body.mode ?? 'head-pointer'),
                        target_av: targetAv,
                        tombstone: null,
                    };
                    writeFileSync(join(domainsDir, `${domain}.json`), JSON.stringify(manifest, null, 2));
                    return sendJson(res, 200, manifest);
                }
            }
            // Serve embedded .av file payloads as HTML when Host is <name>.av
            const reqHost = (req.headers.host ?? '').split(':')[0];
            if (req.method === 'GET' && reqHost.endsWith('.av')) {
                const domainJsonPath = join(config.dataDir, 'domains', `${reqHost}.json`);
                let avPath = join(process.cwd(), reqHost);
                let contractMode = 'immutable';
                if (existsSync(domainJsonPath)) {
                    const domainCfg = JSON.parse(readFileSync(domainJsonPath, 'utf8'));
                    contractMode = domainCfg.mode ?? 'head-pointer';
                    if (contractMode === 'tombstone') {
                        return sendJson(res, 410, {
                            error: 'Retracted',
                            domain: reqHost,
                            tombstone: domainCfg.tombstone ?? { reason: 'Local retraction' },
                        });
                    }
                    if (domainCfg.target_av) {
                        avPath = join(process.cwd(), domainCfg.target_av);
                    }
                }
                if (existsSync(avPath)) {
                    const validatorBin = process.env.AV_SCHEMA_VALIDATE
                        ?? join(process.cwd(), '../prime-forge/crates/target/debug/av-schema-validate');
                    try {
                        execFileSync(validatorBin, ['--csl', '--quantum', avPath], { stdio: 'pipe' });
                    }
                    catch (err) {
                        const msg = err && typeof err === 'object' && 'stderr' in err
                            ? String(err.stderr)
                            : 'CSL gate rejected artifact';
                        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
                        return res.end(`403 Forbidden (Ξ-Constitution CSL Gate)\n${msg}`);
                    }
                    const raw = readFileSync(avPath, 'utf8').replace(/\r\n/g, '\n');
                    const lines = raw.split('\n');
                    const tStart = lines.indexOf('tensors:');
                    const mStart = lines.indexOf('meta:');
                    if (tStart !== -1 && mStart > tStart) {
                        const entries = [];
                        for (const line of lines.slice(tStart + 1, mStart)) {
                            const m = line.match(/^\s+file_([^:]+):\s+"([^"]+)"$/);
                            if (m)
                                entries.push([m[1], Buffer.from(m[2], 'base64')]);
                        }
                        const reqPath = url.pathname.replace(/^\/+/, '');
                        if (reqPath) {
                            const found = entries.find(([k]) => k === reqPath);
                            if (found) {
                                const ct = reqPath.endsWith('_json') ? 'application/json; charset=utf-8'
                                    : reqPath.endsWith('_js') ? 'application/javascript; charset=utf-8'
                                        : reqPath.endsWith('_css') ? 'text/css; charset=utf-8'
                                            : reqPath.endsWith('_html') ? 'text/html; charset=utf-8'
                                                : 'text/plain; charset=utf-8';
                                res.writeHead(200, { 'Content-Type': ct, 'Content-Length': found[1].length });
                                return res.end(found[1]);
                            }
                            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
                            return res.end('File not found in .av payload');
                        }
                        const badge = '<span style="display:inline-block;padding:2px 8px;border-radius:12px;background:#0f5132;color:#d1e7dd;font-size:12px;font-family:sans-serif;margin-left:8px;">&#x1F512; IMMUTABLE</span>';
                        const html = `<!doctype html><html><head><meta charset="utf-8"><title>${reqHost}</title></head><body><h1>${reqHost}${badge}</h1><p>${entries.length} embedded files</p><ul>${entries.map(([k]) => `<li><a href="/${k}"><code>${k}</code></a></li>`).join('')}</ul></body></html>`;
                        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(html) });
                        return res.end(html);
                    }
                }
            }
            if (req.method === 'POST' && url.pathname === '/av/register') {
                const body = (await readJsonBody(req));
                const decision = await resolver.register(body);
                return sendJson(res, decision.allowed ? 201 : 400, decision);
            }
            if (req.method === 'POST' && url.pathname === '/av/execute') {
                const body = await readJsonBody(req);
                const domain = typeof body.domain === 'string' ? body.domain : defaultDomain;
                const input = (typeof body.input === 'object' && body.input !== null ? body.input : {});
                const result = await runtime.execute(domain, input);
                return sendJson(res, 200, result);
            }
            if (req.method === 'GET' && (url.pathname === '/av/manifest' || (url.pathname === '/' && !config.upstreamUrl))) {
                const hostHeader = req.headers.host?.split(':')[0];
                const queryDomain = url.searchParams.get('domain');
                const targetDomain = queryDomain ?? (hostHeader?.endsWith('.av') ? hostHeader : defaultDomain);
                const artifact = resolver.resolve(targetDomain);
                if (!artifact) {
                    return sendJson(res, 404, { error: `Unknown .av domain: ${targetDomain}` });
                }
                if (url.pathname === '/' && artifact.payload && typeof artifact.payload.html === 'string') {
                    if (!artifact.coneVerified) {
                        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
                        res.end('Cone verification failed.');
                        return;
                    }
                    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
                    res.end(artifact.payload.html);
                    return;
                }
                return sendJson(res, 200, {
                    domain: artifact.domain,
                    artifactId: artifact.id,
                    lipschitzBound: artifact.lipschitzBound,
                    coneVerified: artifact.coneVerified,
                    payload: artifact.payload,
                });
            }
            // ---- Sovereign mailbox host routes (/avmail/*) ----
            // POST /avmail/auth/nonce?address=<addr> — challenge nonce issuance
            if (req.method === 'POST' && url.pathname === '/avmail/auth/nonce') {
                const address = url.searchParams.get('address');
                if (!address || !address.startsWith('avmail:')) {
                    return sendJson(res, 400, { error: 'INVALID_ADDRESS' });
                }
                const nonce = mailboxHost.issueNonce(address);
                return sendJson(res, 200, { nonce, address, ttl_ms: 300000 });
            }
            // POST /avmail/auth/session — session creation after signed challenge
            if (req.method === 'POST' && url.pathname === '/avmail/auth/session') {
                const body = await readJsonBody(req);
                const address = String(body.address ?? '');
                const signature = String(body.signature ?? '');
                const nonce = String(body.nonce ?? '');
                const timestamp = String(body.timestamp ?? '');
                const publicKey = String(body.publicKey ?? '');
                const generation = Number(body.generation ?? 1);
                const valid = verifyAuthChallenge({ nonce, address, timestamp }, signature, publicKey, generation);
                if (!valid) {
                    return sendJson(res, 401, { error: 'INVALID_CHALLENGE' });
                }
                const token = mailboxHost.createSession(address);
                return sendJson(res, 200, { token, address, ttl_ms: 86400000 });
            }
            // GET /avmail/mailbox/{address} — public fetch of signed mailbox contract
            if (req.method === 'GET' && url.pathname.startsWith('/avmail/mailbox/')) {
                const address = url.pathname.slice('/avmail/mailbox/'.length);
                const result = mailboxHost.getContract(address);
                if (!result.found) {
                    return sendJson(res, 404, { error: result.error ?? 'MAILBOX_NOT_FOUND' });
                }
                return sendJson(res, 200, result.contract);
            }
            // PUT /avmail/mailbox/{address} — publish/update signed mailbox contract
            if (req.method === 'PUT' && url.pathname.startsWith('/avmail/mailbox/')) {
                const address = url.pathname.slice('/avmail/mailbox/'.length);
                const token = extractToken(req.headers);
                const body = await readJsonBody(req);
                const result = mailboxHost.putContract(address, body, token ?? undefined);
                return sendJson(res, result.status, result.body ?? { error: result.error });
            }
            // ---- Sovereign message & receipt routes (/avmail/relay, /avmail/message/{id}, /avmail/receipt) ----
            // POST /avmail/relay — sender submits signed envelope; server verifies + stores + issues delivery receipt
            if (req.method === 'POST' && url.pathname === '/avmail/relay') {
                const body = await readJsonBody(req);
                const envelope = validateMailEnvelope(body);
                // Recipient mailbox contract must exist and verify.
                const recipient = envelope.to[0];
                const contractResult = mailboxHost.getContract(recipient);
                if (!contractResult.found || !contractResult.contract) {
                    return sendJson(res, 404, { error: 'RECIPIENT_NOT_FOUND' });
                }
                if (!verifyMailboxContract(contractResult.contract)) {
                    return sendJson(res, 403, { error: 'RECIPIENT_CONTRACT_INVALID' });
                }
                // Sender signature must verify against envelope.from key.
                if (!verifyMailEnvelope(envelope, envelope.from)) {
                    return sendJson(res, 403, { error: 'SENDER_SIGNATURE_INVALID' });
                }
                // Local mailbox policy check at relay time (E5).
                // The recipient decides who can reach them — no global reputation, no backscatter.
                const policy = getPolicy(contractResult.contract);
                const decision = decidePolicy(policy, envelope.from, false, // allowlist: no allowlist field on contract yet; sender not listed
                false, // stamp: no stamp carried in E3 envelope
                false);
                if (!decision.allowed) {
                    return sendJson(res, 403, { error: 'POLICY_REJECTED', detail: `accept=${policy.accept}` });
                }
                // Content-addressed message id = sha256(canonical unsigned envelope).
                const id = messageId(envelope);
                const messagesDir = join(config.dataDir, 'mail', 'messages');
                mkdirSync(messagesDir, { recursive: true });
                const messagePath = join(messagesDir, `${id}.av`);
                // Idempotent dedup: duplicate id → return existing delivery receipt, do not re-store.
                const deliveryReceiptPath = join(config.dataDir, 'mail', 'receipts', id, 'delivery.av');
                if (existsSync(messagePath)) {
                    const existing = readFileSync(deliveryReceiptPath, 'utf8');
                    return sendJson(res, 200, { status: 'duplicate', message: id, receipt: JSON.parse(existing) });
                }
                // Store ciphertext (encrypted body handled client-side E4; we store verbatim).
                try {
                    writeFileSync(messagePath, JSON.stringify(envelope, null, 2), 'utf8');
                }
                catch (err) {
                    return sendJson(res, 500, { error: 'STORAGE_FAILED', detail: err instanceof Error ? err.message : String(err) });
                }
                // Issue server delivery receipt signed by node key.
                const deliveryReceipt = signDeliveryReceipt({
                    av: 'av/mail-delivery-receipt/v1',
                    message: id,
                    recipient,
                    received_at: new Date().toISOString(),
                    sig: { alg: 'ed25519', key: nodeKey, value: '' },
                }, nodePrivateKey);
                mkdirSync(join(config.dataDir, 'mail', 'receipts', id), { recursive: true });
                writeFileSync(deliveryReceiptPath, JSON.stringify(deliveryReceipt, null, 2), 'utf8');
                return sendJson(res, 200, { status: 'delivered', message: id, receipt: deliveryReceipt });
            }
            // GET /avmail/message/{id} — public fetch of stored envelope (ciphertext) by content id
            if (req.method === 'GET' && url.pathname.startsWith('/avmail/message/')) {
                const id = url.pathname.slice('/avmail/message/'.length);
                const messagePath = join(config.dataDir, 'mail', 'messages', `${id}.av`);
                if (!existsSync(messagePath)) {
                    return sendJson(res, 404, { error: 'MESSAGE_NOT_FOUND' });
                }
                const envelope = JSON.parse(readFileSync(messagePath, 'utf8'));
                return sendJson(res, 200, envelope);
            }
            // POST /avmail/receipt — recipient submits signed recipient receipt
            if (req.method === 'POST' && url.pathname === '/avmail/receipt') {
                const body = await readJsonBody(req);
                const receipt = validateMailReceipt(body);
                // Recipient receipt must be signed by a valid key (recipient's owner key).
                if (!verifyRecipientReceipt(receipt)) {
                    return sendJson(res, 403, { error: 'RECIPIENT_RECEIPT_SIGNATURE_INVALID' });
                }
                // Message must exist.
                const messagePath = join(config.dataDir, 'mail', 'messages', `${receipt.message}.av`);
                if (!existsSync(messagePath)) {
                    return sendJson(res, 404, { error: 'MESSAGE_NOT_FOUND' });
                }
                const recipientReceiptPath = join(config.dataDir, 'mail', 'receipts', receipt.message, 'recipient.av');
                try {
                    mkdirSync(join(config.dataDir, 'mail', 'receipts', receipt.message), { recursive: true });
                    writeFileSync(recipientReceiptPath, JSON.stringify(receipt, null, 2), 'utf8');
                }
                catch (err) {
                    return sendJson(res, 500, { error: 'STORAGE_FAILED', detail: err instanceof Error ? err.message : String(err) });
                }
                return sendJson(res, 200, { status: 'received', message: receipt.message, receipt });
            }
            if (config.upstreamUrl) {
                const upstream = new URL(config.upstreamUrl);
                const proxyReq = httpRequest({
                    hostname: upstream.hostname,
                    port: upstream.port || 80,
                    path: req.url ?? '/',
                    method: req.method,
                    headers: {
                        ...req.headers,
                        host: upstream.host,
                        'x-forwarded-host': req.headers.host ?? defaultDomain,
                        'x-sovereign-domain': defaultDomain,
                    },
                }, (proxyRes) => {
                    res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
                    proxyRes.pipe(res);
                });
                proxyReq.on('error', (err) => {
                    sendJson(res, 502, { error: `Upstream unreachable (${config.upstreamUrl}): ${err.message}` });
                });
                req.pipe(proxyReq);
                return;
            }
            return sendJson(res, 404, { error: 'Not Found' });
        }
        catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            return sendJson(res, 500, { error: message });
        }
    };
    let server;
    if (config.tls) {
        const creds = await anchor.issueCert(defaultDomain);
        server = createHttpsServer({ key: creds.key, cert: creds.cert, ca: creds.ca }, requestHandler);
    }
    else {
        server = createHttpServer(requestHandler);
    }
    return {
        server,
        dag,
        resolver,
        runtime,
        anchor,
        close: () => new Promise((resolve, reject) => {
            server.close((err) => (err ? reject(err) : resolve()));
        }),
    };
}
