// Cryptographic primitives used by the ledger: hashing, canonical
// serialisation, and Ed25519 node signatures.

const crypto = require('crypto');

function sha256(data) {
  return crypto.createHash('sha256').update(String(data)).digest('hex');
}

// Deterministic JSON: object keys are sorted recursively so that the same
// logical value always hashes to the same digest on every node.
function canonical(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value === undefined ? null : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function sign(data, privateKeyPem) {
  return crypto.sign(null, Buffer.from(data), privateKeyPem).toString('base64');
}

function verify(data, signature, publicKeyPem) {
  if (typeof signature !== 'string' || typeof publicKeyPem !== 'string') return false;
  try {
    return crypto.verify(null, Buffer.from(data), publicKeyPem, Buffer.from(signature, 'base64'));
  } catch {
    return false;
  }
}

// A node's identity on the network is derived from its public key, so a
// node cannot claim another node's ID without holding its private key.
function fingerprint(publicKeyPem) {
  return sha256(publicKeyPem.trim()).slice(0, 16);
}

// ---------------------------------------------------------------------------
// Sealed sharing (encrypted TLP:AMBER)
//
// Each node also owns an X25519 key pair used only for encryption. To share
// a record with chosen organisations:
//   1. the record is encrypted once with a random 256-bit content key
//      (AES-256-GCM);
//   2. a fresh ephemeral X25519 key is agreed with each recipient's public
//      key, HKDF-SHA256 turns the shared secret into a wrapping key, and the
//      content key is encrypted (AES-256-GCM) separately for each recipient.
// Only holders of a recipient private key can recover the content key.
// `aad` (the record's reference) is authenticated, so ciphertext cannot be
// moved into another record. Everything uses Node's built-in crypto module.
// ---------------------------------------------------------------------------

const SEAL_ALG = 'X25519-HKDF-SHA256/AES-256-GCM';

function generateEncryptionKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function wrappingKey(sharedSecret, aad, nodeId) {
  return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.from(String(aad)), Buffer.from(`threatledger-seal:${nodeId}`), 32));
}

function gcmEncrypt(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad)));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

function gcmDecrypt(key, box, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  decipher.setAAD(Buffer.from(String(aad)));
  decipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(box.ct, 'base64')), decipher.final()]);
}

// recipients: [{ nodeId, encryptionKey (X25519 public key, PEM) }]
function seal(value, recipients, aad) {
  const contentKey = crypto.randomBytes(32);
  const body = gcmEncrypt(contentKey, Buffer.from(canonical(value)), aad);
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const keys = {};
  for (const r of recipients) {
    const shared = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: crypto.createPublicKey(r.encryptionKey) });
    keys[r.nodeId] = gcmEncrypt(wrappingKey(shared, aad, r.nodeId), contentKey, aad);
  }
  return {
    alg: SEAL_ALG,
    ephemeralKey: ephemeral.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    body,
    keys,
  };
}

// Returns the decrypted value, or null if this node is not a recipient.
// Throws if the ciphertext was tampered with.
function open(sealed, nodeId, privateKeyPem, aad) {
  const box = sealed?.keys?.[nodeId];
  if (!box || sealed.alg !== SEAL_ALG) return null;
  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(privateKeyPem),
    publicKey: crypto.createPublicKey(sealed.ephemeralKey),
  });
  const contentKey = gcmDecrypt(wrappingKey(shared, aad, nodeId), box, aad);
  return JSON.parse(gcmDecrypt(contentKey, sealed.body, aad).toString('utf8'));
}

module.exports = { sha256, canonical, generateKeyPair, sign, verify, fingerprint, generateEncryptionKeyPair, seal, open, SEAL_ALG };
