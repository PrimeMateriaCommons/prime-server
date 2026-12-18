import { createHash, verify as edVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
export class GatewayTrust {
    pinnedPath;
    revokedPath;
    constructor(dataDir) {
        mkdirSync(dataDir, { recursive: true });
        this.pinnedPath = join(dataDir, 'gateway-pinned.json');
        this.revokedPath = join(dataDir, 'gateway-revocations.json');
        if (!existsSync(this.pinnedPath))
            writeFileSync(this.pinnedPath, '[]', 'utf8');
        if (!existsSync(this.revokedPath))
            writeFileSync(this.revokedPath, '[]', 'utf8');
    }
    listPinned() {
        return JSON.parse(readFileSync(this.pinnedPath, 'utf8'));
    }
    pin(gw) {
        const list = this.listPinned().filter((g) => g.id !== gw.id);
        list.push(gw);
        writeFileSync(this.pinnedPath, JSON.stringify(list, null, 2), 'utf8');
    }
    unpin(id) {
        writeFileSync(this.pinnedPath, JSON.stringify(this.listPinned().filter((g) => g.id !== id), null, 2), 'utf8');
    }
    listRevoked() {
        return JSON.parse(readFileSync(this.revokedPath, 'utf8'));
    }
    revoke(id, reason = 'manual') {
        const list = this.listRevoked().filter((r) => r.gatewayId !== id);
        list.push({ gatewayId: id, revokedAt: new Date().toISOString(), reason });
        writeFileSync(this.revokedPath, JSON.stringify(list, null, 2), 'utf8');
        this.unpin(id);
    }
    isRevoked(id) {
        return this.listRevoked().some((r) => r.gatewayId === id);
    }
    verifyInbound(gatewayId, signatureBase64, payload) {
        if (this.isRevoked(gatewayId))
            return false;
        const gw = this.listPinned().find((g) => g.id === gatewayId);
        if (!gw)
            return false;
        try {
            return edVerify('ed25519', Buffer.from(payload, 'utf8'), gw.publicKeyPem, Buffer.from(signatureBase64, 'base64'));
        }
        catch {
            return false;
        }
    }
    digestOf(content) {
        return createHash('sha256').update(content, 'utf8').digest('hex');
    }
}
