// Each node owns an Ed25519 key pair. Its node ID is the fingerprint of the
// public key, and every transaction and block it produces is signed with it.

const fs = require('fs');
const path = require('path');
const { generateKeyPair, generateEncryptionKeyPair, fingerprint, sha256, sign } = require('../lib/crypto');

function loadIdentity({ dataDir, port, nodeName }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const file = path.join(dataDir, `node-${port}.identity.json`);

  let keys;
  if (fs.existsSync(file)) {
    keys = JSON.parse(fs.readFileSync(file, 'utf8'));
  } else {
    keys = generateKeyPair();
    fs.writeFileSync(file, JSON.stringify(keys, null, 2), { mode: 0o600 });
    console.log(`[identity] generated new node key pair at ${file}`);
  }

  // Separate X25519 key pair for encrypted (sealed) TLP:AMBER sharing.
  // Added to existing identity files on first start; kept in the same
  // data directory (git-ignored), never in .env.
  if (!keys.encryptionPublicKey || !keys.encryptionPrivateKey) {
    const enc = generateEncryptionKeyPair();
    keys = { ...keys, encryptionPublicKey: enc.publicKey, encryptionPrivateKey: enc.privateKey };
    fs.writeFileSync(file, JSON.stringify(keys, null, 2), { mode: 0o600 });
    console.log(`[identity] generated encryption key pair for sealed sharing`);
  }

  return {
    nodeId: fingerprint(keys.publicKey),
    name: nodeName,
    publicKey: keys.publicKey,
    privateKey: keys.privateKey,
    encryptionPublicKey: keys.encryptionPublicKey,
    encryptionPrivateKey: keys.encryptionPrivateKey,
    // Signed with the node's Ed25519 key so peers know the encryption key
    // really belongs to this node ID.
    encryptionKeySig: sign(keys.encryptionPublicKey, keys.privateKey),
    // Fallback JWT secret derived from the private key, so nothing secret
    // has to be configured for local development.
    derivedSecret: sha256(`jwt:${keys.privateKey}`),
  };
}

module.exports = { loadIdentity };
