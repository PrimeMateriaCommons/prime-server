import type { MailboxContract } from './schemas.ts';
/**
 * Sovereign mailbox federation (E6).
 *
 * Cross-host mail delivery: a mailbox contract lists one or more prime-server
 * hosts. A sender verifies the recipient's contract signature (E1), then
 * submits the envelope to one of the listed hosts. If unreachable, the
 * envelope is queued for store-and-forward retry until its `expires` time.
 *
 * Messages are content-addressed (id = sha256(canonical unsigned envelope)),
 * so mirrors can store identical envelopes and the recipient can pull from
 * any listed host via authenticated inbox (E2).
 */
export interface FederationHost {
    url: string;
    lastFailure?: number;
    failureCount: number;
}
/** Extract the list of federation hosts from a verified mailbox contract. */
export declare function resolveHosts(contract: {
    hosts: string[];
}): FederationHost[];
/** Pick the host with the fewest failures (simple round-robin-ish selection). */
export declare function selectHost(hosts: FederationHost[]): FederationHost | null;
/** Record a failed delivery attempt against a host. */
export declare function recordFailure(hosts: FederationHost[], url: string): void;
/**
 * Submit a signed envelope to a single host's /avmail/relay endpoint.
 * Returns the host's response (delivery receipt on success).
 * Throws on network failure or non-2xx response.
 */
export declare function submitToHost(host: string, envelope: unknown): Promise<{
    status: number;
    body: unknown;
}>;
/**
 * Queue directory layout (under config.dataDir):
 *   mail/queue/<message-id>.json   # { envelope, expiresAt, attempts, lastAttempt }
 */
export interface QueueEntry {
    envelope: unknown;
    expiresAt: string;
    attempts: number;
    lastAttempt?: number;
}
/** Ensure the queue directory exists. */
export declare function ensureQueueDir(dataDir: string): string;
/** Path for a queued envelope. */
export declare function queuePath(dataDir: string, messageId: string): string;
/** Enqueue an envelope for store-and-forward retry. */
export declare function enqueue(dataDir: string, messageId: string, entry: QueueEntry): void;
/** List all queued entries. */
export declare function listQueue(dataDir: string): Array<{
    messageId: string;
    entry: QueueEntry;
}>;
/** Remove a queued entry once delivered or expired. */
export declare function dequeue(dataDir: string, messageId: string): void;
/**
 * Process the store-and-forward queue: retry each queued envelope against its
 * recipient's hosts. Delivered entries are removed; expired entries are dropped.
 * Returns the count of successfully delivered entries.
 */
export declare function processQueue(dataDir: string, resolveHostsFor: (address: string) => Promise<FederationHost[] | null>, submit?: (host: string, envelope: unknown) => Promise<{
    status: number;
    body: unknown;
}>): Promise<{
    delivered: number;
    dropped: number;
    retried: number;
}>;
/**
 * Rotate a mailbox to a new owner keypair, incrementing generation and
 * linking `prev` to the previous contract's address.
 */
export declare function rotateMailbox(prevContract: MailboxContract, newKeyPair: {
    publicKey: string;
    privateKey: string;
}, opts?: {
    hosts?: string[];
    policy?: MailboxContract['policy'];
}): MailboxContract;
/**
 * Validate a rotation chain of mailbox contracts ordered newest-to-oldest
 * (`[current, ..., genesis]`). Every contract must pass signature and address
 * binding verification, and each `prev` pointer must match the next contract's
 * address with strictly decreasing generation.
 */
export declare function verifyRotationChain(contracts: MailboxContract[]): {
    valid: true;
} | {
    valid: false;
    reason: string;
};
