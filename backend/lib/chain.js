// Pure ledger logic: transactions, blocks, Merkle roots, validation and
// fork choice. Nothing in here touches the database or the network, which
// keeps it easy to test and identical on every node.

const { sha256, canonical, sign, verify, fingerprint } = require('./crypto');

// INDICATOR_SUBMIT_SEALED carries an encrypted TLP:AMBER indicator that only
// the listed recipient organisations can decrypt (see seal/open in crypto.js).
const TX_TYPES = ['INDICATOR_SUBMIT', 'INDICATOR_SUBMIT_SEALED', 'INDICATOR_VOTE', 'INDICATOR_REVOKE'];
const MAX_CLOCK_DRIFT_MS = 5 * 60 * 1000;

// ---------------------------------------------------------------------------
// Merkle tree
// ---------------------------------------------------------------------------

function merkleRoot(ids) {
  if (!ids.length) return sha256('');
  let layer = ids.slice();
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = i + 1 < layer.length ? layer[i + 1] : left;
      next.push(sha256(left + right));
    }
    layer = next;
  }
  return layer[0];
}

// ---------------------------------------------------------------------------
// Genesis — identical on every node so independent chains are compatible.
// ---------------------------------------------------------------------------

function blockHeader(block) {
  return {
    index: block.index,
    timestamp: block.timestamp,
    prevHash: block.prevHash,
    merkleRoot: block.merkleRoot,
    validator: block.validator,
  };
}

function hashBlock(block) {
  return sha256(canonical(blockHeader(block)));
}

const GENESIS = (() => {
  const block = {
    index: 0,
    timestamp: Date.UTC(2026, 0, 1),
    prevHash: '0'.repeat(64),
    merkleRoot: merkleRoot([]),
    validator: null,
    transactions: [],
    signature: null,
  };
  block.hash = hashBlock(block);
  return Object.freeze(block);
})();

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

function txBody(tx) {
  return {
    type: tx.type,
    payload: tx.payload,
    origin: tx.origin,
    author: tx.author,
    timestamp: tx.timestamp,
  };
}

function hashTx(tx) {
  return sha256(canonical(txBody(tx)));
}

function createTx({ type, payload, author }, identity, now = Date.now()) {
  const tx = {
    type,
    payload,
    origin: { nodeId: identity.nodeId, nodeName: identity.name, publicKey: identity.publicKey },
    author,
    timestamp: now,
  };
  tx.id = hashTx(tx);
  tx.signature = sign(tx.id, identity.privateKey);
  return tx;
}

function verifyTx(tx) {
  if (!tx || typeof tx !== 'object') return fail('transaction is not an object');
  if (!TX_TYPES.includes(tx.type)) return fail(`unknown transaction type ${tx.type}`);
  if (!tx.origin || typeof tx.origin.publicKey !== 'string') return fail('missing origin');
  if (fingerprint(tx.origin.publicKey) !== tx.origin.nodeId) return fail('origin nodeId does not match its public key');
  if (hashTx(tx) !== tx.id) return fail(`transaction ${short(tx.id)} hash mismatch`);
  if (!verify(tx.id, tx.signature, tx.origin.publicKey)) return fail(`transaction ${short(tx.id)} has an invalid signature`);
  return ok();
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

function createBlock(prev, transactions, identity, now = Date.now()) {
  const block = {
    index: prev.index + 1,
    timestamp: Math.max(now, prev.timestamp),
    prevHash: prev.hash,
    merkleRoot: merkleRoot(transactions.map((t) => t.id)),
    validator: { nodeId: identity.nodeId, name: identity.name, publicKey: identity.publicKey },
    transactions,
  };
  block.hash = hashBlock(block);
  block.signature = sign(block.hash, identity.privateKey);
  return block;
}

function verifyBlock(block, prev, now = Date.now()) {
  if (!block || typeof block !== 'object') return fail('block is not an object');
  if (block.index !== prev.index + 1) return fail(`expected index ${prev.index + 1}, got ${block.index}`);
  if (block.prevHash !== prev.hash) return fail(`block ${block.index} does not link to previous hash`);
  if (typeof block.timestamp !== 'number' || block.timestamp < prev.timestamp) {
    return fail(`block ${block.index} timestamp goes backwards`);
  }
  if (block.timestamp > now + MAX_CLOCK_DRIFT_MS) return fail(`block ${block.index} is from the future`);
  if (!Array.isArray(block.transactions) || !block.transactions.length) {
    return fail(`block ${block.index} has no transactions`);
  }

  const v = block.validator;
  if (!v || typeof v.publicKey !== 'string' || fingerprint(v.publicKey) !== v.nodeId) {
    return fail(`block ${block.index} validator identity is invalid`);
  }
  if (merkleRoot(block.transactions.map((t) => t.id)) !== block.merkleRoot) {
    return fail(`block ${block.index} Merkle root mismatch`);
  }
  if (hashBlock(block) !== block.hash) return fail(`block ${block.index} hash mismatch`);
  if (!verify(block.hash, block.signature, v.publicKey)) return fail(`block ${block.index} signature is invalid`);

  const seen = new Set();
  for (const tx of block.transactions) {
    const res = verifyTx(tx);
    if (!res.valid) return fail(`block ${block.index}: ${res.reason}`);
    // Each organisation seals only its own transactions into its blocks.
    if (tx.origin.nodeId !== v.nodeId) return fail(`block ${block.index} contains a transaction from another node`);
    if (seen.has(tx.id)) return fail(`block ${block.index} contains duplicate transaction ${short(tx.id)}`);
    seen.add(tx.id);
  }
  return ok();
}

function validateChain(blocks, now = Date.now()) {
  if (!Array.isArray(blocks) || !blocks.length) return fail('chain is empty');
  if (blocks[0].hash !== GENESIS.hash || hashBlock(blocks[0]) !== GENESIS.hash) {
    return { ...fail('genesis block does not match'), at: 0 };
  }
  const seenTx = new Set();
  for (let i = 1; i < blocks.length; i++) {
    const res = verifyBlock(blocks[i], blocks[i - 1], now);
    if (!res.valid) return { ...res, at: i };
    for (const tx of blocks[i].transactions) {
      if (seenTx.has(tx.id)) return { ...fail(`transaction ${short(tx.id)} replayed in block ${i}`), at: i };
      seenTx.add(tx.id);
    }
  }
  return { valid: true, height: blocks.length - 1, transactions: seenTx.size };
}

// Fork choice: the longest chain wins; on equal length the chain whose tip
// hash sorts lowest wins, so every honest node converges deterministically.
function isBetterChain(candidate, current) {
  if (candidate.height !== current.height) return candidate.height > current.height;
  return candidate.tipHash < current.tipHash;
}

function stripBlock(doc) {
  if (!doc) return doc;
  const { _id, __v, createdAt, updatedAt, ...block } = doc;
  return block;
}

function ok() {
  return { valid: true };
}
function fail(reason) {
  return { valid: false, reason };
}
function short(id) {
  return String(id).slice(0, 10);
}

module.exports = {
  TX_TYPES,
  GENESIS,
  merkleRoot,
  hashBlock,
  hashTx,
  createTx,
  verifyTx,
  createBlock,
  verifyBlock,
  validateChain,
  isBetterChain,
  stripBlock,
};
