/**
 * Client-side Ed25519 key custody & /avmail/auth/* challenge-response (U1).
 * Keys stay in WebCrypto/IndexedDB; prime-server never receives private keys.
 */

const DB_NAME = 'prime-server-keys';
const STORE_NAME = 'identity';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(STORE_NAME);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function generateAndStoreKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
  const pubB64 = btoa(String.fromCharCode(...new Uint8Array(spki)));

  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put({ kp, pubB64 }, 'owner');
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  return { publicKeyB64: pubB64 };
}

export async function loadKeyPair() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get('owner');
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

export async function authenticateMailbox(address) {
  const entry = await loadKeyPair();
  if (!entry) throw new Error('NO_LOCAL_KEYPAIR');

  const nonceRes = await fetch('/avmail/auth/nonce', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address }),
  });
  if (!nonceRes.ok) throw new Error(`NONCE_FAILED_${nonceRes.status}`);
  const { nonce } = await nonceRes.json();

  const sigBuf = await crypto.subtle.sign('Ed25519', entry.kp.privateKey, new TextEncoder().encode(nonce));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));

  const verifyRes = await fetch('/avmail/auth/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, nonce, signature: sigB64 }),
  });
  if (!verifyRes.ok) throw new Error(`AUTH_VERIFY_FAILED_${verifyRes.status}`);
  return verifyRes.json();
}
