import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import { Worker } from 'node:worker_threads';
import { MerkleDag, type WitnessNode, hashPayload } from '../pweh/witness.ts';

const execFileAsync = promisify(execFile);

export const HOST_BOT_BUDGET_MANIFEST = {
  substrate: 'nodejs',
  nodeVersion: process.version,
  v8Version: process.versions.v8,
  botBudget: 'high' as const,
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
export async function gateDecide(artifact: HoloArtifact): Promise<GateDecision> {
  if (artifact.botBudget === 0) {
    return {
      allowed: false,
      reason: `Refused pure WASM/PIRTM artifact (botBudget=0) on high-budget Node.js host`,
      gateSource: 'ts-stub',
      botBudget: 'high',
    };
  }

  const rustBin = process.env.GATE_DECIDE_BIN;
  if (rustBin) {
    if (!existsSync(rustBin)) {
      return {
        allowed: false,
        reason: `HALT: GATE_DECIDE_BIN configured (${rustBin}) but binary not found`,
        gateSource: 'rust-gate-decide',
        botBudget: 'low',
      };
    }
    try {
      const { stdout } = await execFileAsync(rustBin, ['--json', JSON.stringify(artifact)], {
        timeout: 2000,
        encoding: 'utf8',
      });
      const parsed = JSON.parse(stdout) as { allowed: boolean; reason: string };
      if (typeof parsed.allowed !== 'boolean') {
        throw new Error('Invalid JSON response from gate-decide');
      }
      return {
        allowed: parsed.allowed,
        reason: parsed.reason,
        gateSource: 'rust-gate-decide',
        botBudget: 'low',
      };
    } catch (err) {
      const e = err as { killed?: boolean; signal?: string; message?: string };
      if (e.killed || e.signal === 'SIGTERM') {
        return {
          allowed: false,
          reason: 'HALT: gate-decide timeout (>2000ms)',
          gateSource: 'rust-gate-decide',
          botBudget: 'low',
        };
      }
      return {
        allowed: false,
        reason: `HALT: Rust gate-decide failed (fail-closed): ${e.message ?? String(err)}`,
        gateSource: 'rust-gate-decide',
        botBudget: 'low',
      };
    }
  }

  // TS dev stub (explicitly marked botBudget: 'high')
  if (!artifact.domain.endsWith('.av')) {
    return {
      allowed: false,
      reason: `Invalid domain "${artifact.domain}": must end with .av`,
      gateSource: 'ts-stub',
      botBudget: 'high',
    };
  }
  if (!artifact.coneVerified) {
    return {
      allowed: false,
      reason: `Cone verification failed for ${artifact.id}`,
      gateSource: 'ts-stub',
      botBudget: 'high',
    };
  }
  if (
    typeof artifact.lipschitzBound !== 'number' ||
    artifact.lipschitzBound >= 1.0 ||
    artifact.lipschitzBound < 0
  ) {
    return {
      allowed: false,
      reason: `Contractivity bound out of range (${artifact.lipschitzBound}): must be in [0, 1)`,
      gateSource: 'ts-stub',
      botBudget: 'high',
    };
  }
  return {
    allowed: true,
    reason: 'Verified .holo proof and contractivity cone (ts-stub)',
    gateSource: 'ts-stub',
    botBudget: 'high',
  };
}

/**
 * Sovereign local .av domain resolver.
 */
export class AvResolver {
  private readonly registry = new Map<string, HoloArtifact>();

  async register(artifact: HoloArtifact): Promise<GateDecision> {
    const decision = await gateDecide(artifact);
    if (!decision.allowed) {
      return decision;
    }
    this.registry.set(artifact.domain, artifact);
    return decision;
  }

  resolve(domain: string): HoloArtifact | undefined {
    return this.registry.get(domain);
  }

  listDomains(): string[] {
    return Array.from(this.registry.keys());
  }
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
export class PirtmRuntime {
  private readonly resolver: AvResolver;
  private readonly dag: MerkleDag;

  constructor(resolver: AvResolver, dag: MerkleDag) {
    this.resolver = resolver;
    this.dag = dag;
  }

  async execute(domain: string, input: Record<string, unknown>): Promise<ExecutionResult> {
    const artifact = this.resolver.resolve(domain);
    if (!artifact) {
      throw new Error(`Unresolved .av domain: ${domain}`);
    }

    const decision = await gateDecide(artifact);
    if (!decision.allowed) {
      throw new Error(`gate-decide rejected ${domain}: ${decision.reason}`);
    }

    const inputHash = hashPayload(JSON.stringify(input));
    let executionMode: 'wasm' | 'manifest' = 'manifest';
    let wasmResult: unknown = undefined;

    if (artifact.wasmBase64) {
      const args = Array.isArray(input.args) ? (input.args as number[]) : [];
      wasmResult = await runWasmBounded(artifact.wasmBase64, artifact.entrypoint, args, 5000);
      executionMode = 'wasm';
    }

    const output: Record<string, unknown> = {
      status: 'ok',
      domain: artifact.domain,
      entrypoint: artifact.entrypoint,
      executionMode,
      ...(wasmResult !== undefined ? { wasmResult } : { echo: input }),
      contractivity: artifact.lipschitzBound,
    };
    const outputHash = hashPayload(JSON.stringify(output));

    const witness = this.dag.append({
      transform_id: artifact.id,
      input_hash: inputHash,
      output_hash: outputHash,
      lipschitz_bound: artifact.lipschitzBound,
      resonance_status: artifact.lipschitzBound === 0 ? 'CONVERGED' : 'CONTRACTIVE',
    });

    return {
      domain: artifact.domain,
      artifactId: artifact.id,
      executionMode,
      output,
      witness,
      merkleRoot: this.dag.root,
    };
  }
}

const WASM_WORKER_CODE = `
const { parentPort, workerData } = require('node:worker_threads');
(async () => {
  const wasmBytes = Buffer.from(workerData.wasmBase64, 'base64');
  const memory = new WebAssembly.Memory({ initial: 1, maximum: 4096 }); // 256MB max
  const { instance } = await WebAssembly.instantiate(wasmBytes, { env: { memory } });
  const fn = instance.exports[workerData.entrypoint];
  if (typeof fn !== 'function') {
    throw new Error('WASM entrypoint "' + workerData.entrypoint + '" not found');
  }
  const result = fn(...workerData.args);
  parentPort.postMessage({ ok: true, result });
})().catch((err) => {
  parentPort.postMessage({ ok: false, error: err && err.message ? err.message : String(err) });
});
`;

export function runWasmBounded(
  wasmBase64: string,
  entrypoint: string,
  args: number[],
  timeoutMs = 5000,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(WASM_WORKER_CODE, {
      eval: true,
      workerData: { wasmBase64, entrypoint, args },
    });

    const timer = setTimeout(() => {
      void worker.terminate();
      reject(new Error(`HALT: WASM execution exceeded ${timeoutMs}ms timeout`));
    }, timeoutMs);

    worker.once('message', (msg: { ok: boolean; result?: unknown; error?: string }) => {
      clearTimeout(timer);
      void worker.terminate();
      if (msg.ok) {
        resolve(msg.result);
      } else {
        reject(new Error(msg.error ?? 'WASM execution failed'));
      }
    });

    worker.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}
