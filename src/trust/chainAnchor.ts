export class ChainTrustAnchor {
  private readonly rpcUrl: string;
  private readonly contractAddress: string;

  constructor(contractAddress = '0x5FbDB2315678afecb367f032d93F642f64180aa3', rpcUrl = 'http://127.0.0.1:8545') {
    this.contractAddress = contractAddress;
    this.rpcUrl = rpcUrl;
  }

  private async rpc(method: string, params: unknown[]): Promise<unknown> {
    const res = await fetch(this.rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    const json = (await res.json()) as { result?: unknown; error?: { message: string } };
    if (json.error) throw new Error(json.error.message);
    return json.result;
  }

  async anchorDagRoot(fromAddress: string, dagRoot: string): Promise<string> {
    const cleanRoot = dagRoot.replace(/^sha256:/, '').padStart(64, '0');
    // anchor(bytes32) selector: 0x2c64d845 (keccak256("anchor(bytes32)")[:4])
    const data = `0x2c64d845${cleanRoot}`;
    const txHash = await this.rpc('eth_sendTransaction', [
      { from: fromAddress, to: this.contractAddress, data },
    ]);
    return String(txHash);
  }

  async verifyRoot(nodeAddress: string, expectedDagRoot: string): Promise<boolean> {
    const cleanAddr = nodeAddress.replace(/^0x/, '').toLowerCase().padStart(64, '0');
    // dagRoots(address) selector: 0x3b8b2f5a
    const result = String(
      await this.rpc('eth_call', [{ to: this.contractAddress, data: `0x3b8b2f5a${cleanAddr}` }, 'latest']),
    );
    const expected = `0x${expectedDagRoot.replace(/^sha256:/, '').toLowerCase().padStart(64, '0')}`;
    return result.toLowerCase() === expected;
  }
}
