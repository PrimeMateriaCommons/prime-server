export declare class ChainTrustAnchor {
    private readonly rpcUrl;
    private readonly contractAddress;
    constructor(contractAddress?: string, rpcUrl?: string);
    private rpc;
    anchorDagRoot(fromAddress: string, dagRoot: string): Promise<string>;
    verifyRoot(nodeAddress: string, expectedDagRoot: string): Promise<boolean>;
}
