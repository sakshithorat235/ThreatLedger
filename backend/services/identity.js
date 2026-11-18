// Each node owns an Ed25519 key pair. Its node ID is the fingerprint of the
// public key, and every transaction and block it produces is signed with it.

const fs = require('fs');
const path = require('path');
const { generateKeyPair, fingerprint, sha256 } = require('../lib/crypto');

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

  return {
    nodeId: fingerprint(keys.publicKey),
    name: nodeName,
    publicKey: keys.publicKey,
    privateKey: keys.privateKey,
    // Fallback JWT secret derived from the private key, so nothing secret
    // has to be configured for local development.
    derivedSecret: sha256(`jwt:${keys.privateKey}`),
  };
}

module.exports = { loadIdentity };
