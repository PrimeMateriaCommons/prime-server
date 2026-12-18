/**
 * Sovereign mailbox data-flow control (E11):
 *   - Transmission label: `'processing' | 'transmission-authorized'` (default `'processing'`)
 *   - Egress gate at relay: refuses `'processing'` with typed residual
 *   - Explicit declassify with recorded audit/decision
 *   - Receipt flow decision
 */

export type TransmissionLabel = 'processing' | 'transmission-authorized';

export interface LabeledMessage {
  id: string;
  transmission_label?: TransmissionLabel;
  declassified_by?: string;
  declassified_at?: string;
}

export type EgressDecision =
  | { permitted: true; label: 'transmission-authorized'; flowDecision: 'permitted' }
  | { permitted: false; label: 'processing'; residual: 'EGRESS_REFUSED_PROCESSING_ONLY'; flowDecision: 'refused' };

export function getTransmissionLabel(msg: LabeledMessage): TransmissionLabel {
  return msg.transmission_label ?? 'processing';
}

export function checkEgressGate(msg: LabeledMessage): EgressDecision {
  const label = getTransmissionLabel(msg);
  if (label !== 'transmission-authorized') {
    return {
      permitted: false,
      label: 'processing',
      residual: 'EGRESS_REFUSED_PROCESSING_ONLY',
      flowDecision: 'refused',
    };
  }
  return {
    permitted: true,
    label: 'transmission-authorized',
    flowDecision: 'permitted',
  };
}

export function declassifyForTransmission(
  msg: LabeledMessage,
  actor: string,
  ts = new Date().toISOString(),
): LabeledMessage {
  if (!actor) throw new Error('DECLASSIFY_ACTOR_REQUIRED');
  return {
    ...msg,
    transmission_label: 'transmission-authorized',
    declassified_by: actor,
    declassified_at: ts,
  };
}
