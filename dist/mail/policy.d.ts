import type { MailboxContract } from './schemas.ts';
/**
 * Sovereign mailbox local policy (E5).
 *
 * Each mailbox contract carries `policy.accept` (allowlist/request/stamp/open)
 * and `policy.receipt` (required/optional). Policy is enforced at relay time
 * by the recipient's host — spam is a local problem, not a provider problem.
 * No backscatter: rejections are silent by default.
 */
export type AcceptPolicy = 'allowlist' | 'request' | 'stamp' | 'open';
export type ReceiptPolicy = 'required' | 'optional';
export interface MailboxPolicy {
    accept: AcceptPolicy;
    receipt: ReceiptPolicy;
}
/** Extract the policy from a mailbox contract, defaulting to open if absent. */
export declare function getPolicy(contract: MailboxContract): MailboxPolicy;
/**
 * Policy decision at relay time.
 *
 * @param policy — the recipient's mailbox policy
 * @param senderAddress — the sender's avmail address (from envelope.from key binding)
 * @param allowlisted — whether senderAddress is on the recipient's allowlist (checked by caller)
 * @param hasStamp — whether the envelope carries a valid stamp (checked by caller)
 * @param hasApprovedRequest — whether an approved introduction exists (checked by caller)
 * @returns { allowed, bounce } — whether to accept, and whether to send a bounce back to sender
 */
export declare function decidePolicy(policy: MailboxPolicy, senderAddress: string, allowlisted: boolean, hasStamp: boolean, hasApprovedRequest: boolean): {
    allowed: boolean;
    bounce: boolean;
};
