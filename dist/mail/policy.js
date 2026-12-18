/** Extract the policy from a mailbox contract, defaulting to open if absent. */
export function getPolicy(contract) {
    return {
        accept: contract.policy.accept,
        receipt: contract.policy.receipt,
    };
}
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
export function decidePolicy(policy, senderAddress, allowlisted, hasStamp, hasApprovedRequest) {
    switch (policy.accept) {
        case 'open':
            return { allowed: true, bounce: false };
        case 'allowlist':
            return { allowed: allowlisted, bounce: false };
        case 'request':
            return { allowed: hasApprovedRequest, bounce: false };
        case 'stamp':
            return { allowed: hasStamp, bounce: false };
        default:
            // Fail-closed: unknown policy rejects everything, no backscatter.
            return { allowed: false, bounce: false };
    }
}
