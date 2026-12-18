import { createHash } from 'node:crypto';
import { verifyMailboxContract } from './identity.ts';
import type { MailboxContract } from './schemas.ts';

/**
 * Sovereign mailbox scale (E12):
 *   - Peer lookup with signature + address-binding verification (E12.2, E12.5)
 *   - Content-addressed blob replication verification (E12.4)
 *   - Multi-host outage fallback (E12.1, E12.3)
 */

export async function peerLookupContract(
  address: string,
  peers: string[],
  fetchContract: (peer: string, addr: string) => Promise<MailboxContract | null>,
): Promise<{ contract: MailboxContract; peer: string } | null> {
  for (const peer of peers) {
    try {
      const contract = await fetchContract(peer, address);
      if (!contract) continue;
      if (contract.address !== address) continue;
      if (!verifyMailboxContract(contract)) continue;
      return { contract, peer };
    } catch {
      /* peer unreachable; try next */
    }
  }
  return null;
}

export function verifyReplicatedBlob(expectedSha256Hex: string, data: Buffer): boolean {
  const actual = createHash('sha256').update(data).digest('hex');
  return actual === expectedSha256Hex;
}

export async function submitWithOutageFallback<T>(
  hosts: string[],
  submit: (host: string) => Promise<T>,
): Promise<{ host: string; result: T }> {
  let lastErr: unknown;
  for (const host of hosts) {
    try {
      const result = await submit(host);
      return { host, result };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr ?? new Error('NO_HOSTS_AVAILABLE');
}
