import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
export function hashPayload(data) {
    return createHash('sha256').update(data).digest('hex');
}
function canonicalSigningPayload(fields) {
    return JSON.stringify({
        transform_id: fields.transform_id,
        input_hash: fields.input_hash,
        output_hash: fields.output_hash,
        lipschitz_bound: fields.lipschitz_bound,
        resonance_status: fields.resonance_status,
        parent_root: fields.parent_root,
    });
}
export function computeWitnessId(witness) {
    return hashPayload(JSON.stringify(witness));
}
/**
 * Local append-only Merkle DAG of PWEH Witness Objects.
 * Signs each witness with the node's local ed25519 keypair (`verification_hash`).
 */
export class MerkleDag {
    nodes = [];
    currentRoot = '0'.repeat(64);
    logPath;
    privateKeyPem;
    publicKeyPem;
    constructor(logPath, keyDir) {
        this.logPath = logPath;
        if (this.logPath) {
            const dir = dirname(this.logPath);
            mkdirSync(dir, { recursive: true });
            const resolvedKeyDir = keyDir ?? join(homedir(), '.av', 'keys');
            const keys = this.loadOrCreateKeypair(resolvedKeyDir);
            this.privateKeyPem = keys.privateKey;
            this.publicKeyPem = keys.publicKey;
            this.loadFromDisk();
        }
        else {
            const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
                privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
                publicKeyEncoding: { type: 'spki', format: 'pem' },
            });
            this.privateKeyPem = privateKey;
            this.publicKeyPem = publicKey;
        }
    }
    get root() {
        return this.currentRoot;
    }
    get size() {
        return this.nodes.length;
    }
    getAll() {
        return this.nodes;
    }
    append(params) {
        if (params.lipschitz_bound >= 1.0 && params.resonance_status !== 'REJECTED') {
            throw new Error(`Contractivity violation: lipschitz_bound (${params.lipschitz_bound}) must be < 1.0 for non-rejected transitions`);
        }
        const unsigned = {
            ...params,
            parent_root: this.currentRoot,
        };
        const verification_hash = sign(null, Buffer.from(canonicalSigningPayload(unsigned), 'utf8'), this.privateKeyPem).toString('hex');
        const witness = {
            ...unsigned,
            verification_hash,
            timestamp: new Date().toISOString(),
        };
        const id = computeWitnessId(witness);
        const node = { id, witness };
        this.nodes.push(node);
        this.currentRoot = hashPayload(`${this.currentRoot}:${id}`);
        if (this.logPath) {
            appendFileSync(this.logPath, `${JSON.stringify(node)}\n`, 'utf8');
        }
        return node;
    }
    verifyIntegrity() {
        let expectedRoot = '0'.repeat(64);
        for (const node of this.nodes) {
            const w = node.witness;
            if (w.parent_root !== expectedRoot) {
                return false;
            }
            if (computeWitnessId(w) !== node.id) {
                return false;
            }
            const sigValid = verify(null, Buffer.from(canonicalSigningPayload({
                transform_id: w.transform_id,
                input_hash: w.input_hash,
                output_hash: w.output_hash,
                lipschitz_bound: w.lipschitz_bound,
                resonance_status: w.resonance_status,
                parent_root: w.parent_root,
            }), 'utf8'), this.publicKeyPem, Buffer.from(w.verification_hash, 'hex'));
            if (!sigValid) {
                return false;
            }
            expectedRoot = hashPayload(`${expectedRoot}:${node.id}`);
        }
        return expectedRoot === this.currentRoot;
    }
    loadOrCreateKeypair(keyDir) {
        if (process.platform === 'win32' &&
            !process.argv.includes('--insecure-key-store') &&
            process.env.PRIME_INSECURE_KEY_STORE !== 'true') {
            throw new Error('HALT: POSIX 0600 key permissions are ignored on Windows. Pass --insecure-key-store or set PRIME_INSECURE_KEY_STORE=true to acknowledge plaintext key storage.');
        }
        mkdirSync(keyDir, { recursive: true, mode: 0o700 });
        const privPath = join(keyDir, 'node.ed25519');
        const pubPath = join(keyDir, 'node.ed25519.pub');
        if (existsSync(privPath) && existsSync(pubPath)) {
            chmodSync(privPath, 0o600);
            return {
                privateKey: readFileSync(privPath, 'utf8'),
                publicKey: readFileSync(pubPath, 'utf8'),
            };
        }
        const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
            publicKeyEncoding: { type: 'spki', format: 'pem' },
        });
        writeFileSync(privPath, privateKey, { mode: 0o600 });
        chmodSync(privPath, 0o600);
        writeFileSync(pubPath, publicKey, { mode: 0o644 });
        return { privateKey, publicKey };
    }
    loadFromDisk() {
        if (!this.logPath || !existsSync(this.logPath)) {
            return;
        }
        const lines = readFileSync(this.logPath, 'utf8')
            .split('\n')
            .filter((line) => line.trim().length > 0);
        for (const line of lines) {
            const node = JSON.parse(line);
            this.nodes.push(node);
            this.currentRoot = hashPayload(`${this.currentRoot}:${node.id}`);
        }
    }
}
