import { type MailboxContract } from './schemas.ts';
/**
 * Sovereign mailbox host (E2).
 *
 * prime-server stores signed mailbox contracts by address and serves them
 * publicly. The inbox and publish endpoints are gated behind signed-challenge
 * owner authentication.
 *
 * Storage layout (under config.dataDir):
 *   mail/mailboxes/<address>.av     # signed mailbox contract
 *   mail/sessions/                   # (E2: ephemeral; E7 persists)
 */
export interface MailboxHostConfig {
    dataDir: string;
}
export declare class MailboxHost {
    private readonly mailboxesDir;
    constructor(config: MailboxHostConfig);
    /** Path for a mailbox contract file. */
    private contractPath;
    /**
     * GET /avmail/mailbox/{address} — public fetch of a signed mailbox contract.
     * Returns the contract as stored (signature preserved verbatim).
     */
    getContract(address: string): {
        found: boolean;
        contract?: MailboxContract;
        error?: string;
    };
    /**
     * PUT /avmail/mailbox/{address} — publish/update a signed mailbox contract.
     * Requires a valid session token bound to `address` (signed-challenge auth).
     * Verifies signature and address binding before storing.
     * Fail-closed: invalid signature, address mismatch, or session failure → rejected.
     */
    putContract(address: string, contract: unknown, sessionToken?: string): {
        ok: boolean;
        status: number;
        body?: unknown;
        error?: string;
    };
    /** Challenge nonce issuance for address (used by auth flow). */
    issueNonce(address: string): string;
    /** Session creation after successful challenge (used by auth flow). */
    createSession(address: string): string;
    /** Destroy a session. */
    destroySession(token: string): void;
    /** Count of pending nonces (observability). */
    nonceCount(): number;
    /** Count of active sessions (observability). */
    sessionCount(): number;
}
