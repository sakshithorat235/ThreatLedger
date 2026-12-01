const test = require('node:test');
const assert = require('node:assert/strict');

const { generateKeyPair, fingerprint, sha256, verify } = require('../lib/crypto');
const chain = require('../lib/chain');
const { merkleProof, verifyMerkleProof, buildReceipt, RECEIPT_FORMAT } = require('../lib/proof');
const ioc = require('../lib/indicators');

const ids = (n) => Array.from({ length: n }, (_, i) => sha256(`leaf-${i}`));

test('merkle proofs verify for every leaf of trees of many sizes', () => {
  for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 16, 17]) {
    const leaves = ids(n);
    const root = chain.merkleRoot(leaves);
    for (let i = 0; i < n; i++) {
      const path = merkleProof(leaves, i);
      assert.equal(verifyMerkleProof(leaves[i], path, root), true, `n=${n} i=${i}`);
    }
  }
});

test('single-leaf proof is empty and root equals the leaf', () => {
  const [leaf] = ids(1);
  assert.deepEqual(merkleProof([leaf], 0), []);
  assert.equal(verifyMerkleProof(leaf, [], leaf), true);
});

test('tampered leaves, paths and roots are rejected', () => {
  const leaves = ids(7);
  const root = chain.merkleRoot(leaves);
  const path = merkleProof(leaves, 3);
  assert.equal(verifyMerkleProof(sha256('other'), path, root), false);
  assert.equal(verifyMerkleProof(leaves[3], path, sha256('root')), false);

  const swapped = path.map((s, i) => (i === 0 ? { ...s, position: s.position === 'left' ? 'right' : 'left' } : s));
  assert.equal(verifyMerkleProof(leaves[3], swapped, root), false);

  const altered = path.map((s, i) => (i === 1 ? { ...s, hash: sha256('x') } : s));
  assert.equal(verifyMerkleProof(leaves[3], altered, root), false);
  assert.equal(verifyMerkleProof(leaves[3], path.slice(1), root), false);
  assert.equal(verifyMerkleProof(leaves[3], [{ hash: 'x', position: 'up' }], root), false);
  assert.throws(() => merkleProof(leaves, 7), RangeError);
});

test('receipts carry a verifiable proof and confirmation headers', () => {
  const keys = generateKeyPair();
  const id = { ...keys, name: 'Alice SOC', nodeId: fingerprint(keys.publicKey) };
  const tx = (v) =>
    chain.createTx(
      { type: 'INDICATOR_SUBMIT', payload: ioc.validateSubmission({ value: v }).value, author: { name: 'a' } },
      id,
    );
  const b1 = chain.createBlock(chain.GENESIS, [tx('203.0.113.1'), tx('203.0.113.2'), tx('203.0.113.3')], id);
  const b2 = chain.createBlock(b1, [tx('203.0.113.4')], id);
  const b3 = chain.createBlock(b2, [tx('203.0.113.5')], id);

  const target = b1.transactions[2];
  const r = buildReceipt({ txId: target.id, block: b1, laterBlocks: [b2, b3], issuedBy: { nodeId: id.nodeId } });

  assert.equal(r.format, RECEIPT_FORMAT);
  assert.equal(chain.verifyTx(r.transaction).valid, true);
  assert.equal(verifyMerkleProof(r.transaction.id, r.merkleProof, r.block.header.merkleRoot), true);
  assert.equal(chain.hashBlock(r.block.header), r.block.hash);
  assert.equal(verify(r.block.hash, r.block.signature, r.block.header.validator.publicKey), true);

  let prev = r.block.hash;
  for (const c of r.confirmations) {
    assert.equal(c.header.prevHash, prev);
    assert.equal(chain.hashBlock(c.header), c.hash);
    prev = c.hash;
  }
  assert.deepEqual(r.tip, { index: 3, hash: b3.hash });
  assert.throws(() => buildReceipt({ txId: 'nope', block: b1, laterBlocks: [], issuedBy: {} }));
});
