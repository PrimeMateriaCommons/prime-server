import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createHash } from 'node:crypto';
import { keygen, signMailboxContract } from '../src/mail/identity.ts';
import { deriveAddress } from '../src/mail/address.ts';
import { peerLookupContract, verifyReplicatedBlob, submitWithOutageFallback } from '../src/mail/scale.ts';

describe('mailbox scale (E12)', () => {
  it('E12.2 + E12.5: peerLookupContract accepts valid signed contract and rejects mismatched key/address', async () => {
    const kp = keygen();
    const other = keygen();
    const addr = deriveAddress(kp.publicKey, 1);

    const valid = signMailboxContract(
      {
        av: 'av/mailbox/v1',
        address: addr,
        owner_key: kp.publicKey,
        hosts: ['https://h1.example', 'https://h2.example'],
        generation: 1,
        policy: { accept: 'open', receipt: 'optional' },
      },
      kp.privateKey,
    );

    const forged = signMailboxContract(
      {
        av: 'av/mailbox/v1',
        address: addr,
        owner_key: other.publicKey,
        hosts: ['https://evil.example'],
        generation: 1,
        policy: { accept: 'open', receipt: 'optional' },
      },
      other.privateKey,
    );

    const res = await peerLookupContract(addr, ['https://bad-peer', 'https://good-peer'], async (peer) => {
      if (peer === 'https://bad-peer') return forged;
      return valid;
    });
    assert.ok(res);
    assert.equal(res.peer, 'https://good-peer');
    assert.equal(res.contract.address, addr);
  });

  it('E12.1 + E12.3: submitWithOutageFallback falls back to h2 when h1 is down', async () => {
    const out = await submitWithOutageFallback(['https://h1.example', 'https://h2.example'], async (host) => {
      if (host === 'https://h1.example') throw new Error('ECONNREFUSED');
      return { deliveredTo: host };
    });
    assert.equal(out.host, 'https://h2.example');
    assert.deepEqual(out.result, { deliveredTo: 'https://h2.example' });
  });

  it('E12.4: verifyReplicatedBlob accepts matching sha256 and rejects tampered mirror data', () => {
    const original = Buffer.from('sovereign-encrypted-blob', 'utf8');
    const digest = createHash('sha256').update(original).digest('hex');

    assert.equal(verifyReplicatedBlob(digest, original), true);
    assert.equal(verifyReplicatedBlob(digest, Buffer.from('tampered-blob', 'utf8')), false);
  });
});
