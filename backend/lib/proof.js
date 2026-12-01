// Merkle inclusion proofs and integrity receipts.
//
// A receipt lets anyone verify — without trusting the issuing node — that a
// signed transaction is included in a block, that the block was signed by its
// validator, and that the block is buried under the rest of the chain.

const { sha256 } = require('./crypto');
const { hashBlock } = require('./chain');

const RECEIPT_FORMAT = 'threatledger-receipt/v1';

// Sibling path for leaf `index`, matching merkleRoot() in lib/chain.js:
// parent = sha256(left + right) over hex strings; an odd layer duplicates its
// last element.
function merkleProof(ids, index) {
  if (!Array.isArray(ids) || index < 0 || index >= ids.length) {
    throw new RangeError('leaf index out of range');
  }
  const path = [];
  let layer = ids.slice();
  let i = index;
  while (layer.length > 1) {
    const isRight = i % 2 === 1;
    const siblingIndex = isRight ? i - 1 : i + 1;
    const sibling = siblingIndex < layer.length ? layer[siblingIndex] : layer[i];
    path.push({ hash: sibling, position: isRight ? 'left' : 'right' });

    const next = [];
    for (let j = 0; j < layer.length; j += 2) {
      const left = layer[j];
      const right = j + 1 < layer.length ? layer[j + 1] : left;
      next.push(sha256(left + right));
    }
    layer = next;
    i = Math.floor(i / 2);
  }
  return path;
}

function verifyMerkleProof(leaf, path, root) {
  if (typeof leaf !== 'string' || !Array.isArray(path)) return false;
  let acc = leaf;
  for (const step of path) {
    if (!step || typeof step.hash !== 'string') return false;
    if (step.position === 'left') acc = sha256(step.hash + acc);
    else if (step.position === 'right') acc = sha256(acc + step.hash);
    else return false;
  }
  return acc === root;
}

function header(block) {
  return {
    index: block.index,
    timestamp: block.timestamp,
    prevHash: block.prevHash,
    merkleRoot: block.merkleRoot,
    validator: block.validator,
  };
}

// Build a receipt for `txId` contained in `block`, with `laterBlocks` being
// every block after it up to the current tip (ascending index).
function buildReceipt({ txId, block, laterBlocks, issuedBy, anchor = null, now = Date.now() }) {
  const ids = block.transactions.map((t) => t.id);
  const index = ids.indexOf(txId);
  if (index === -1) throw new Error('transaction is not in this block');
  const tip = laterBlocks.length ? laterBlocks[laterBlocks.length - 1] : block;

  return {
    format: RECEIPT_FORMAT,
    issuedAt: now,
    issuedBy,
    transaction: block.transactions[index],
    block: {
      header: header(block),
      hash: block.hash,
      signature: block.signature,
      txIndex: index,
      txCount: ids.length,
    },
    merkleProof: merkleProof(ids, index),
    confirmations: laterBlocks.map((b) => ({ header: header(b), hash: b.hash, signature: b.signature })),
    tip: { index: tip.index, hash: tip.hash },
    anchor,
  };
}

module.exports = { RECEIPT_FORMAT, merkleProof, verifyMerkleProof, buildReceipt, hashHeader: hashBlock };
