/**
 * Runtime, Trust & Federation Console (U3).
 */

export async function fetchDag() {
  const res = await fetch('/dag');
  if (!res.ok) throw new Error(`DAG_FAILED_${res.status}`);
  return res.json();
}

export async function fetchAttestations() {
  const res = await fetch('/api/attestations');
  if (!res.ok) throw new Error(`ATTESTATIONS_FAILED_${res.status}`);
  return res.json();
}

export async function fetchMailHealth(session) {
  const res = await fetch('/avmail/health', {
    headers: { 'X-AV-Session': session },
  });
  if (!res.ok) throw new Error(`MAIL_HEALTH_FAILED_${res.status}`);
  return res.json();
}

export async function fetchDomains(session) {
  const res = await fetch('/api/domains', {
    headers: { 'X-AV-Session': session },
  });
  if (!res.ok) throw new Error(`DOMAINS_FAILED_${res.status}`);
  return res.json();
}
