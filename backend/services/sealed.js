// Encrypted TLP:AMBER sharing: building a sealed payload for chosen
// organisations, and opening sealed records this node is a recipient of.

const crypto = require('crypto');
const { seal, open } = require('../lib/crypto');
const { unsealView } = require('../lib/indicators');

class SealError extends Error {
  constructor(message) {
    super(message);
    this.userMessage = message;
  }
}

// data: a validated submission with tlp AMBER and recipients (node IDs).
// The sharing node is always a recipient so it can read its own record.
function buildSealedPayload(data, identity, network) {
  const { recipients = [], ...secret } = data;
  const directory = network ? network.recipientDirectory() : [];
  const chosen = [];
  for (const nodeId of recipients) {
    if (nodeId === identity.nodeId) continue;
    const entry = directory.find((d) => d.nodeId === nodeId);
    if (!entry) {
      throw new SealError(`Organisation ${nodeId} is not a known peer with an encryption key, so it cannot be a recipient.`);
    }
    chosen.push(entry);
  }
  if (!chosen.length) throw new SealError('Choose at least one other organisation to share this TLP:AMBER indicator with.');

  const self = { nodeId: identity.nodeId, name: identity.name, encryptionKey: identity.encryptionPublicKey };
  const all = [self, ...chosen];
  const ref = crypto.randomBytes(32).toString('hex');
  return {
    ref,
    tlp: 'AMBER',
    recipients: all.map((r) => ({ nodeId: r.nodeId, nodeName: r.name })),
    sealed: seal(secret, all, ref),
    ...(Number.isInteger(data.validDays) ? { validDays: data.validDays } : {}),
  };
}

// The view of an indicator as this node is allowed to see it.
function viewFor(ind, identity) {
  return unsealView(ind, identity.nodeId, (sealed, aad) => open(sealed, identity.nodeId, identity.encryptionPrivateKey, aad));
}

module.exports = { buildSealedPayload, viewFor, SealError };
