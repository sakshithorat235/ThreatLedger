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

module.exports = { sha256, canonical, generateKeyPair, sign, verify, fingerprint };
