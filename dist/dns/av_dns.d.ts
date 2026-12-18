import { type Socket } from 'node:dgram';
export interface AvDnsServer {
    socket: Socket;
    port: number;
    close: () => Promise<void>;
}
/**
 * Starts a local UDP DNS server that resolves `*.av` domains to `127.0.0.1`.
 */
export declare function startAvDnsServer(options?: {
    host?: string;
    port?: number;
}): Promise<AvDnsServer>;
