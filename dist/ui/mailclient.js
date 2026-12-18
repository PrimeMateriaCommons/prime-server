/**
 * Sovereign .av Mail Client (U2):
 *   - Inbox fetch (GET /avmail/inbox/{address})
 *   - Compose & relay (POST /avmail/relay) with explicit E11 declassification
 */

export async function fetchInbox(address, token) {
  const res = await fetch(`/avmail/inbox/${encodeURIComponent(address)}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`INBOX_FETCH_FAILED_${res.status}`);
  return res.json();
}

export async function sendMailEnvelope(envelope, declassified) {
  if (!declassified) {
    throw new Error('EGRESS_REFUSED_PROCESSING_ONLY');
  }
  const res = await fetch('/avmail/relay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...envelope, transmission_label: 'transmission-authorized' }),
  });
  if (!res.ok) throw new Error(`RELAY_FAILED_${res.status}`);
  return res.json();
}
