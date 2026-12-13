import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export type ResonanceStatus = 'CONVERGED' | 'CONTRACTIVE' | 'REJECTED';

/**
 * Canonical Six-Field PWEH (Prime-Weighted Execution Hashing) Witness Object:
 *   1. transform_id
 *   2. input_hash
 *   3. output_hash
 *   4. lipschitz_bound
 *   5. resonance_status
 *   6. verification_hash (ed25519 signature over the first five fields + parent_root)
 *
 * Plus structural DAG fields: `parent_root` and `timestamp`.
 */
export interface PwehWitness {
  transform_id: string;
  input_hash: string;
  output_hash: string;
  lipschitz_bound: number;
  resonance_status: ResonanceStatus;
  verification_hash: string;
  parent_root: string;
  timestamp: string;
}

export interface WitnessNode {
  id: string;
  witness: PwehWitness;
}

export function hashPayload(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

function canonicalSigningPayload(
  fields: Omit<PwehWitness, 'verification_hash' | 'timestamp'>,
): string {
  return JSON.stringify({
    transform_id: fields.transform_id,
    input_hash: fields.input_hash,
    output_hash: fields.output_hash,
    lipschitz_bound: fields.lipschitz_bound,
    resonance_status: fields.resonance_status,
    parent_root: fields.parent_root,
  });
}

export function computeWitnessId(witness: PwehWitness): string {
  return hashPayload(JSON.stringify(witness));
}

/**
 * Local append-only Merkle DAG of PWEH Witness Objects.
 * Signs each witness with the node's local ed25519 keypair (`verification_hash`).
 */
export class MerkleDag {
  private nodes: WitnessNode[] = [];
  private currentRoot: string = '0'.repeat(64);
  private readonly logPath?: string;
  private readonly privateKeyPem: string;
  readonly publicKeyPem: string;

  constructor(logPath?: string, keyDir?: string) {
    this.logPath = logPath;
    if (this.logPath) {
      const dir = dirname(this.logPath);
      mkdirSync(dir, { recursive: true });
      const resolvedKeyDir = keyDir ?? join(homedir(), '.av', 'keys');
      const keys = this.loadOrCreateKeypair(resolvedKeyDir);
      this.privateKeyPem = keys.privateKey;
      this.publicKeyPem = keys.publicKey;
      this.loadFromDisk();
    } else {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' },
      });
      this.privateKeyPem = privateKey;
      this.publicKeyPem = publicKey;
    }
  }

  get root(): string {
    return this.currentRoot;
  }

  get size(): number {
    return this.nodes.length;
  }

  getAll(): readonly WitnessNode[] {
    return this.nodes;
  }

  append(
    params: Omit<PwehWitness, 'parent_root' | 'timestamp' | 'verification_hash'>,
  ): WitnessNode {
    if (params.lipschitz_bound >= 1.0 && params.resonance_status !== 'REJECTED') {
      throw new Error(
        `Contractivity violation: lipschitz_bound (${params.lipschitz_bound}) must be < 1.0 for non-rejected transitions`,
      );
    }

    const unsigned = {
      ...params,
      parent_root: this.currentRoot,
    };

    const verification_hash = sign(
      null,
      Buffer.from(canonicalSigningPayload(unsigned), 'utf8'),
      this.privateKeyPem,
    ).toString('hex');

    const witness: PwehWitness = {
      ...unsigned,
      verification_hash,
      timestamp: new Date().toISOString(),
    };

    const id = computeWitnessId(witness);
    const node: WitnessNode = { id, witness };

    this.nodes.push(node);
    this.currentRoot = hashPayload(`${this.currentRoot}:${id}`);

    if (this.logPath) {
      appendFileSync(this.logPath, `${JSON.stringify(node)}\n`, 'utf8');
    }

    return node;
  }

  verifyIntegrity(): boolean {
    let expectedRoot = '0'.repeat(64);
    for (const node of this.nodes) {
      const w = node.witness;
      if (w.parent_root !== expectedRoot) {
        return false;
      }
      if (computeWitnessId(w) !== node.id) {
        return false;
      }
      const sigValid = verify(
        null,
        Buffer.from(
          canonicalSigningPayload({
            transform_id: w.transform_id,
            input_hash: w.input_hash,
            output_hash: w.output_hash,
            lipschitz_bound: w.lipschitz_bound,
            resonance_status: w.resonance_status,
            parent_root: w.parent_root,
          }),
          'utf8',
        ),
        this.publicKeyPem,
        Buffer.from(w.verification_hash, 'hex'),
      );
      if (!sigValid) {
        return false;
      }
      expectedRoot = hashPayload(`${expectedRoot}:${node.id}`);
    }
    return expectedRoot === this.currentRoot;
  }

  private loadOrCreateKeypair(keyDir: string): { privateKey: string; publicKey: string } {
    if (
      process.platform === 'win32' &&
      !process.argv.includes('--insecure-key-store') &&
      process.env.PRIME_INSECURE_KEY_STORE !== 'true'
    ) {
      throw new Error(
        'HALT: POSIX 0600 key permissions are ignored on Windows. Pass --insecure-key-store or set PRIME_INSECURE_KEY_STORE=true to acknowledge plaintext key storage.',
      );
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

  private loadFromDisk(): void {
    if (!this.logPath || !existsSync(this.logPath)) {
      return;
    }
    const lines = readFileSync(this.logPath, 'utf8')
      .split('\n')
      .filter((line) => line.trim().length > 0);

    for (const line of lines) {
      const node = JSON.parse(line) as WitnessNode;
      this.nodes.push(node);
      this.currentRoot = hashPayload(`${this.currentRoot}:${node.id}`);
    }
  }
}
