// Browser-side cryptography (WebCrypto).
//
// The private key is generated with extractable = false, so no code on this
// page (ours or anyone else's) can read its bytes. It is kept in IndexedDB on
// this device and only ever used through crypto.subtle.sign(). The server
// receives public keys and signatures, never the private key.

const ALGORITHM = {name: 'RSA-PSS', hash: 'SHA-256'} as const;
const SALT_LENGTH = 32; // must match SALT_LENGTH in webapp/signatures.py
const encoder = new TextEncoder();

export type StoredKey = {
  username: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicPem: string;
  createdAt: number;
};

// ---------------------------------------------------------------- payloads --
// Same byte strings as webapp/signatures.py (and protocol.py before it).
export const registerPayload = (user: string, nonce: string) => `REGISTER|${user}|${nonce}`;
export const authPayload = (user: string, nonce: string) => `AUTH|${user}|${nonce}`;
export const rotatePayload = (user: string, nonce: string) => `ROTATE|${user}|${nonce}`;
export const dataPayload = (sender: string, receiver: string, msgId: string, message: string) =>
  `DATA|${sender}|${receiver}|${msgId}|${message}`;

// ----------------------------------------------------------------- helpers --
function toBase64(buf: ArrayBuffer): string {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function toHex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export function randomHex(bytes = 16): string {
  return toHex(crypto.getRandomValues(new Uint8Array(bytes)).buffer);
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
}

// ----------------------------------------------------------------- keys --
export async function generateKeyPair(): Promise<{privateKey: CryptoKey; publicKey: CryptoKey; publicPem: string}> {
  const pair = await crypto.subtle.generateKey(
    {...ALGORITHM, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1])},
    false, // private key cannot be exported
    ['sign', 'verify'],
  );
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  const lines = toBase64(spki).match(/.{1,64}/g) ?? [];
  const publicPem = `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
  return {privateKey: pair.privateKey, publicKey: pair.publicKey, publicPem};
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  return fromBase64(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
}

/** SHA-256 of the key's DER form, written AA:BB:..., the same as the server shows. */
export async function fingerprint(pem: string): Promise<string> {
  const hex = toHex(await crypto.subtle.digest('SHA-256', pemToDer(pem))).toUpperCase();
  return hex.match(/.{2}/g)!.join(':');
}

export async function sign(privateKey: CryptoKey, payload: string): Promise<string> {
  const sig = await crypto.subtle.sign({name: 'RSA-PSS', saltLength: SALT_LENGTH}, privateKey,
    encoder.encode(payload));
  return toBase64(sig);
}

/** Verify with a PEM public key, as Bob's browser does. */
export async function verify(publicPem: string, payload: string, signatureB64: string): Promise<boolean> {
  let sig: Uint8Array<ArrayBuffer>;
  try {
    sig = fromBase64(signatureB64);
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey('spki', pemToDer(publicPem), ALGORITHM, false, ['verify']);
  return crypto.subtle.verify({name: 'RSA-PSS', saltLength: SALT_LENGTH}, key, sig, encoder.encode(payload));
}

// --------------------------------------------------- IndexedDB key store --
// CryptoKey objects can be stored in IndexedDB as they are; a non-extractable
// key stays non-extractable there.
function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('digital-signature-keys', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys', {keyPath: 'username'});
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function withStore<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = fn(db.transaction('keys', mode).objectStore('keys'));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export const loadKey = (username: string) =>
  withStore<StoredKey | undefined>('readonly', s => s.get(username));
export const saveKey = (key: StoredKey) => withStore('readwrite', s => s.put(key));
export const deleteKey = (username: string) => withStore('readwrite', s => s.delete(username));
export const listKeyUsers = () =>
  withStore<IDBValidKey[]>('readonly', s => s.getAllKeys()).then(keys => keys.map(String));
