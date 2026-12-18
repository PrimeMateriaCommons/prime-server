import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { validateMailboxContract } from './schemas.ts';
import { verifyMailboxContract } from './identity.ts';
import { sessionStore, nonceStore } from './auth.ts';
export class MailboxHost {
    mailboxesDir;
    constructor(config) {
        this.mailboxesDir = join(config.dataDir, 'mail', 'mailboxes');
        mkdirSync(this.mailboxesDir, { recursive: true });
    }
    /** Path for a mailbox contract file. */
    contractPath(address) {
        return join(this.mailboxesDir, `${address}.av`);
    }
    /**
     * GET /avmail/mailbox/{address} — public fetch of a signed mailbox contract.
     * Returns the contract as stored (signature preserved verbatim).
     */
    getContract(address) {
        const path = this.contractPath(address);
        if (!existsSync(path)) {
            return { found: false, error: `Mailbox not found: ${address}` };
        }
        const raw = readFileSync(path, 'utf8');
        let parsed;
        try {
            parsed = JSON.parse(raw);
        }
        catch {
            return { found: false, error: `Corrupt mailbox contract: ${address}` };
        }
        return { found: true, contract: parsed };
    }
    /**
     * PUT /avmail/mailbox/{address} — publish/update a signed mailbox contract.
     * Requires a valid session token bound to `address` (signed-challenge auth).
     * Verifies signature and address binding before storing.
     * Fail-closed: invalid signature, address mismatch, or session failure → rejected.
     */
    putContract(address, contract, sessionToken) {
        const exists = existsSync(this.contractPath(address));
        // Structural validation (always required).
        let validated;
        try {
            validated = validateMailboxContract(contract);
        }
        catch (err) {
            return {
                ok: false,
                status: 400,
                body: { error: 'INVALID_MAILBOX_CONTRACT', detail: err instanceof Error ? err.message : String(err) },
            };
        }
        // Address in path must match contract address.
        if (validated.address !== address) {
            return { ok: false, status: 403, body: { error: 'ADDRESS_MISMATCH' } };
        }
        // Bootstrap vs update:
        //   - New address: no session needed — signature + address binding proves key possession.
        //   - Existing address: session required — prevents unauthorized replacement.
        if (exists) {
            if (!sessionToken) {
                return { ok: false, status: 401, body: { error: 'SESSION_REQUIRED_FOR_UPDATE' } };
            }
            const boundAddress = sessionStore.addressOf(sessionToken);
            if (!boundAddress) {
                return { ok: false, status: 401, body: { error: 'INVALID_OR_EXPIRED_SESSION' } };
            }
            if (boundAddress !== address) {
                return { ok: false, status: 403, body: { error: 'SESSION_ADDRESS_MISMATCH' } };
            }
        }
        // Signature + address binding verification (fail-closed, both paths).
        try {
            verifyMailboxContract(validated);
        }
        catch (err) {
            return {
                ok: false,
                status: 403,
                body: { error: 'SIGNATURE_OR_BINDING_INVALID', detail: err instanceof Error ? err.message : String(err) },
            };
        }
        // Store verbatim (signature preserved). Use the contract address as filename.
        const path = this.contractPath(validated.address);
        try {
            writeFileSync(path, JSON.stringify(validated, null, 2), 'utf8');
        }
        catch (err) {
            return {
                ok: false,
                status: 500,
                body: { error: 'STORAGE_FAILED', detail: err instanceof Error ? err.message : String(err) },
            };
        }
        return { ok: true, status: exists ? 200 : 201, body: { status: exists ? 'updated' : 'published', address: validated.address } };
    }
    /** Challenge nonce issuance for address (used by auth flow). */
    issueNonce(address) {
        return nonceStore.issue(address);
    }
    /** Session creation after successful challenge (used by auth flow). */
    createSession(address) {
        return sessionStore.create(address);
    }
    /** Destroy a session. */
    destroySession(token) {
        sessionStore.destroy(token);
    }
    /** Count of pending nonces (observability). */
    nonceCount() {
        return nonceStore.size();
    }
    /** Count of active sessions (observability). */
    sessionCount() {
        return sessionStore.size();
    }
}
