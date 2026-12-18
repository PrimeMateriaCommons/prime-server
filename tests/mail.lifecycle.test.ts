import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keygen } from '../src/mail/identity.ts';
import { deriveAddress } from '../src/mail/address.ts';
import {
  signTombstone,
  verifyTombstone,
  signReset,
  verifyReset,
  saveTombstone,
  isTombstoned,
  saveReset,
  getReset,
} from '../src/mail/lifecycle.ts';

describe('mailbox lifecycle (E9)', () => {
  it('E9.1 + E9.5: tombstone signed by owner verifies, wrong key is rejected', () => {
    const owner = keygen();
    const attacker = keygen();
    const addr = deriveAddress(owner.publicKey, 1);

    const rec = signTombstone(addr, 'retired', owner);
    assert.equal(verifyTombstone(rec, owner.publicKey), true);
    assert.equal(verifyTombstone(rec, attacker.publicKey), false);

    // Tombstone signed by attacker fails verification against owner
    const forged = signTombstone(addr, 'retired', attacker);
    assert.equal(verifyTombstone(forged, owner.publicKey), false);

    const dir = mkdtempSync(join(tmpdir(), 'prime-lifecycle-'));
    try {
      assert.equal(isTombstoned(dir, addr), false);
      saveTombstone(dir, rec);
      assert.equal(isTombstoned(dir, addr), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('E9.2 + E9.5: reset signed by old owner verifies, missing/wrong signature rejected', () => {
    const oldKp = keygen();
    const newKp = keygen();
    const attacker = keygen();
    const oldAddr = deriveAddress(oldKp.publicKey, 1);
    const newAddr = deriveAddress(newKp.publicKey, 2);

    const reset = signReset(oldAddr, newAddr, newKp.publicKey, oldKp);
    assert.equal(verifyReset(reset, oldKp.publicKey), true);
    assert.equal(verifyReset(reset, attacker.publicKey), false);

    // Unsigned / tampered sig rejected
    const noSig = { ...reset, sig: { ...reset.sig, value: '' } };
    assert.equal(verifyReset(noSig, oldKp.publicKey), false);

    const dir = mkdtempSync(join(tmpdir(), 'prime-lifecycle-reset-'));
    try {
      saveReset(dir, reset);
      const loaded = getReset(dir, oldAddr);
      assert.equal(loaded?.new_address, newAddr);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
