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
export declare function hashPayload(data: string | Buffer): string;
export declare function computeWitnessId(witness: PwehWitness): string;
/**
 * Local append-only Merkle DAG of PWEH Witness Objects.
 * Signs each witness with the node's local ed25519 keypair (`verification_hash`).
 */
export declare class MerkleDag {
    private nodes;
    private currentRoot;
    private readonly logPath?;
    private readonly privateKeyPem;
    readonly publicKeyPem: string;
    constructor(logPath?: string, keyDir?: string);
    get root(): string;
    get size(): number;
    getAll(): readonly WitnessNode[];
    append(params: Omit<PwehWitness, 'parent_root' | 'timestamp' | 'verification_hash'>): WitnessNode;
    verifyIntegrity(): boolean;
    private loadOrCreateKeypair;
    private loadFromDisk;
}
