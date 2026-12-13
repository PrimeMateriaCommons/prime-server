import { createHash, verify as edVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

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

export class GatewayTrust {
  private readonly pinnedPath: string;
  private readonly revokedPath: string;

  constructor(dataDir: string) {
    mkdirSync(dataDir, { recursive: true });
    this.pinnedPath = join(dataDir, 'gateway-pinned.json');
    this.revokedPath = join(dataDir, 'gateway-revocations.json');
    if (!existsSync(this.pinnedPath)) writeFileSync(this.pinnedPath, '[]', 'utf8');
    if (!existsSync(this.revokedPath)) writeFileSync(this.revokedPath, '[]', 'utf8');
  }

  listPinned(): PinnedGateway[] {
    return JSON.parse(readFileSync(this.pinnedPath, 'utf8')) as PinnedGateway[];
  }

  pin(gw: PinnedGateway): void {
    const list = this.listPinned().filter((g) => g.id !== gw.id);
    list.push(gw);
    writeFileSync(this.pinnedPath, JSON.stringify(list, null, 2), 'utf8');
  }

  unpin(id: string): void {
    writeFileSync(this.pinnedPath, JSON.stringify(this.listPinned().filter((g) => g.id !== id), null, 2), 'utf8');
  }

  listRevoked(): GatewayRevocation[] {
    return JSON.parse(readFileSync(this.revokedPath, 'utf8')) as GatewayRevocation[];
  }

  revoke(id: string, reason = 'manual'): void {
    const list = this.listRevoked().filter((r) => r.gatewayId !== id);
    list.push({ gatewayId: id, revokedAt: new Date().toISOString(), reason });
    writeFileSync(this.revokedPath, JSON.stringify(list, null, 2), 'utf8');
    this.unpin(id);
  }

  isRevoked(id: string): boolean {
    return this.listRevoked().some((r) => r.gatewayId === id);
  }

  verifyInbound(gatewayId: string, signatureBase64: string, payload: string): boolean {
    if (this.isRevoked(gatewayId)) return false;
    const gw = this.listPinned().find((g) => g.id === gatewayId);
    if (!gw) return false;
    try {
      return edVerify('ed25519', Buffer.from(payload, 'utf8'), gw.publicKeyPem, Buffer.from(signatureBase64, 'base64'));
    } catch {
      return false;
    }
  }

  digestOf(content: string): string {
    return createHash('sha256').update(content, 'utf8').digest('hex');
  }
}