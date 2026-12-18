export interface PinnedGateway {
    id: string;
    publicKeyPem: string;
    botBudget: number;
}
export interface GatewayRevocation {
    gatewayId: string;
    revokedAt: string;
    reason: string;
}
export declare class GatewayTrust {
    private readonly pinnedPath;
    private readonly revokedPath;
    constructor(dataDir: string);
    listPinned(): PinnedGateway[];
    pin(gw: PinnedGateway): void;
    unpin(id: string): void;
    listRevoked(): GatewayRevocation[];
    revoke(id: string, reason?: string): void;
    isRevoked(id: string): boolean;
    verifyInbound(gatewayId: string, signatureBase64: string, payload: string): boolean;
    digestOf(content: string): string;
}
