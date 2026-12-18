import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  getTransmissionLabel,
  checkEgressGate,
  declassifyForTransmission,
  type LabeledMessage,
} from '../src/mail/dataflow.ts';

describe('mailbox data-flow egress gate (E11)', () => {
  it('E11.1 + E11.3: default transmission label is processing (not declassified)', () => {
    const msg: LabeledMessage = { id: 'msg-1' };
    assert.equal(getTransmissionLabel(msg), 'processing');
  });

  it('E11.2 + E11.5: processing message is refused at egress gate with typed residual', () => {
    const msg: LabeledMessage = { id: 'msg-2', transmission_label: 'processing' };
    const decision = checkEgressGate(msg);
    assert.equal(decision.permitted, false);
    if (!decision.permitted) {
      assert.equal(decision.residual, 'EGRESS_REFUSED_PROCESSING_ONLY');
      assert.equal(decision.flowDecision, 'refused');
    }
  });

  it('E11.3 + E11.4 + E11.5: explicit declassify authorizes transmission and records flowDecision', () => {
    const msg: LabeledMessage = { id: 'msg-3' };
    const authorized = declassifyForTransmission(msg, 'owner:alice');
    assert.equal(authorized.transmission_label, 'transmission-authorized');
    assert.equal(authorized.declassified_by, 'owner:alice');
    assert.ok(authorized.declassified_at);

    const decision = checkEgressGate(authorized);
    assert.deepEqual(decision, {
      permitted: true,
      label: 'transmission-authorized',
      flowDecision: 'permitted',
    });
  });
});
