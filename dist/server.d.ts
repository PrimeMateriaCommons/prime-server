import { Server } from 'node:http';
import { MerkleDag } from './pweh/witness.ts';
import { AvResolver, PirtmRuntime } from './runtime/av_resolver.ts';
import { LocalAnchor } from './trust/anchor.ts';
export interface PrimeServerConfig {
    host?: string;
    port?: number;
    dataDir: string;
    tls?: boolean;
    defaultDomain?: string;
    upstreamUrl?: string;
}
export interface PrimeServerInstance {
    server: Server;
    dag: MerkleDag;
    resolver: AvResolver;
    runtime: PirtmRuntime;
    anchor: LocalAnchor;
    close: () => Promise<void>;
}
export declare function createPrimeServer(config: PrimeServerConfig): Promise<PrimeServerInstance>;
