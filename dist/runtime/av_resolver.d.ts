import { MerkleDag, type WitnessNode } from '../pweh/witness.ts';
export declare const HOST_BOT_BUDGET_MANIFEST: {
    substrate: string;
    nodeVersion: any;
    v8Version: any;
    botBudget: 'high';
};
export interface HoloArtifact {
    id: string;
    domain: string;
    lipschitzBound: number;
    coneVerified: boolean;
    entrypoint: string;
    botBudget?: number;
    wasmBase64?: string;
    payload: Record<string, unknown>;
}
export interface GateDecision {
    allowed: boolean;
    reason: string;
    gateSource: 'rust-gate-decide' | 'ts-stub';
    botBudget: 'low' | 'high';
}
/**
 * Invokes the compiled Rust `gate-decide` binary asynchronously (2s timeout) when
 * `GATE_DECIDE_BIN` is configured. Fails closed on missing binary, timeout, or error.
 * Falls back to the TS dev stub (`botBudget: 'high'`) only when `GATE_DECIDE_BIN` is unset.
 */
export declare function gateDecide(artifact: HoloArtifact): Promise<GateDecision>;
/**
 * Sovereign local .av domain resolver.
 */
export declare class AvResolver {
    private readonly registry;
    register(artifact: HoloArtifact): Promise<GateDecision>;
    resolve(domain: string): HoloArtifact | undefined;
    listDomains(): string[];
}
export interface ExecutionResult {
    domain: string;
    artifactId: string;
    executionMode: 'wasm' | 'manifest';
    output: Record<string, unknown>;
    witness: WitnessNode;
    merkleRoot: string;
}
/**
 * PIRTM Runtime: executes verified .holo artifacts (instantiating `core-wasm@1`
 * via `WebAssembly.instantiate` when present) and emits Six-Field PWEH witnesses.
 */
export declare class PirtmRuntime {
    private readonly resolver;
    private readonly dag;
    constructor(resolver: AvResolver, dag: MerkleDag);
    execute(domain: string, input: Record<string, unknown>): Promise<ExecutionResult>;
}
export declare function runWasmBounded(wasmBase64: string, entrypoint: string, args: number[], timeoutMs?: number): Promise<unknown>;
