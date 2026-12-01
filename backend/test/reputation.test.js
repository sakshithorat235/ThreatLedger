// Reputation-weighted voting.

const test = require('node:test');
const assert = require('node:assert/strict');

const { generateKeyPair, fingerprint } = require('../lib/crypto');
const chain = require('../lib/chain');
const ioc = require('../lib/indicators');

function identity(name) {
  const keys = generateKeyPair();
  return { ...keys, name, nodeId: fingerprint(keys.publicKey) };
}

const alice = identity('Alice Bank SOC');
const bob = identity('Bob CERT');
const carol = identity('Carol ISAC');
const dave = identity('Dave Telco');
const mallory = identity('Mallory Corp');

let clock = Date.UTC(2026, 0, 1);
const tick = () => (clock += 1000);

function submit(id, value) {
  const check = ioc.validateSubmission({ value, severity: 'High', threatType: 'c2', confidence: 70 });
  assert.ok(check.ok, check.error);
  return chain.createTx({ type: 'INDICATOR_SUBMIT', payload: check.value, author: { name: 'a' } }, id, tick());
}

function vote(id, value, verdict) {
  const type = ioc.detectType(value);
  const key = ioc.indicatorKey(type, ioc.normalizeValue(type, value));
  return chain.createTx({ type: 'INDICATOR_VOTE', payload: { key, verdict }, author: { name: 'a' } }, id, tick());
}

const keyOf = (value) => {
  const type = ioc.detectType(value);
  return ioc.indicatorKey(type, ioc.normalizeValue(type, value));
};

// Block 1: give Mallory a bad track record (5 reports, each disputed twice)
// and Alice a good one (5 reports, each confirmed twice).
function history() {
  const txs = [];
  for (let i = 0; i < 5; i++) {
    const bad = `junk-${i}.example`;
    txs.push(submit(mallory, bad), vote(bob, bad, 'dispute'), vote(carol, bad, 'dispute'));
    const good = `c2-${i}.example`;
    txs.push(submit(alice, good), vote(bob, good, 'confirm'), vote(carol, good, 'confirm'));
  }
  return { index: 1, transactions: txs };
}

test('voteWeight: neutral 1.0 at reputation 50, bounded to [0.2, 1.5]', () => {
  assert.equal(ioc.voteWeight(50), 1);
  assert.equal(ioc.voteWeight(60), 1.2);
  assert.equal(ioc.voteWeight(25), 0.5);
  assert.equal(ioc.voteWeight(100), 1.5);
  assert.equal(ioc.voteWeight(0), 0.2);
  assert.equal(ioc.voteWeight(undefined), 1);
});

test('reputation formula is unchanged from the Network page version', () => {
  const c = { submissions: 4, confirmationsReceived: 3, corroborations: 2, disputesReceived: 1, revoked: 1 };
  assert.equal(ioc.reputationFromCounts(c), 50 + 4 + 9 + 4 - 6 - 4);
  assert.equal(ioc.reputationFromCounts({ submissions: 0 }), 50);
  assert.equal(ioc.reputationFromCounts({ submissions: 1, disputesReceived: 20 }), 0);
});

test('reputations are computed from replicated state', () => {
  const state = ioc.replayChain([history()]);
  const reps = ioc.computeReputations(state.values());
  assert.equal(reps.get(mallory.nodeId), 0);
  assert.equal(reps.get(alice.nodeId), 85);
  assert.equal(reps.has(bob.nodeId), false, 'an organisation that never reported has no record (neutral)');
});

test('new organisations vote with weight 1: behaviour identical to unweighted scoring', () => {
  const blocks = [{ index: 1, transactions: [submit(dave, 'fresh.example'), vote(bob, 'fresh.example', 'confirm'), vote(carol, 'fresh.example', 'confirm')] }];
  const ind = ioc.replayChain(blocks).get(keyOf('fresh.example'));
  assert.equal(ind.weightedConfirmations, 2);
  assert.equal(ind.status, 'verified');
  assert.equal(ind.score, Math.round(0.6 * 70 + 20 + 12 * 2));
});

test('a low-reputation organisation cannot dispute an indicator on its own', () => {
  const blocks = [history(), { index: 2, transactions: [submit(dave, 'real-threat.example'), vote(mallory, 'real-threat.example', 'dispute')] }];
  const ind = ioc.replayChain(blocks).get(keyOf('real-threat.example'));
  assert.equal(ind.disputes, 1, 'raw count is kept');
  assert.equal(ind.weightedDisputes, 0.2);
  assert.equal(ind.status, 'active', 'unweighted, this would have been "disputed"');
  assert.equal(ind.votes[0].weight, 0.2);
  // The dispute costs 18 × 0.2 ≈ 4 points instead of 18.
  assert.equal(ind.score, Math.round(0.6 * 70 + 20 - 18 * 0.2));
});

test("a trusted organisation's confirmation counts for more", () => {
  const blocks = [history(), { index: 2, transactions: [submit(dave, 'new-c2.example'), vote(alice, 'new-c2.example', 'confirm')] }];
  const ind = ioc.replayChain(blocks).get(keyOf('new-c2.example'));
  assert.equal(ind.votes[0].weight, 1.5);
  assert.equal(ind.weightedConfirmations, 1.5);
  assert.equal(ind.score, Math.round(0.6 * 70 + 20 + 12 * 1.5));
});

test('a trusted dispute outweighs a distrusted confirmation', () => {
  const blocks = [
    history(),
    { index: 2, transactions: [submit(dave, 'contested.example'), vote(mallory, 'contested.example', 'confirm'), vote(alice, 'contested.example', 'dispute')] },
  ];
  const ind = ioc.replayChain(blocks).get(keyOf('contested.example'));
  assert.equal(ind.status, 'disputed');
});

test('deterministic: block-by-block application with reweighing equals a full replay', () => {
  const blocks = [
    history(),
    { index: 2, transactions: [submit(dave, 'x.example'), vote(mallory, 'x.example', 'dispute'), vote(alice, 'x.example', 'confirm')] },
    { index: 3, transactions: [vote(bob, 'junk-0.example', 'confirm'), submit(carol, 'x.example')] },
  ];

  const incremental = new Map();
  for (const block of blocks) {
    for (const tx of block.transactions) {
      const key = tx.type === 'INDICATOR_SUBMIT' ? ioc.indicatorKey(tx.payload.type, tx.payload.value) : tx.payload.key;
      const next = ioc.applyTransaction(incremental.get(key) || null, tx, block.index);
      if (next) incremental.set(key, { ...next, scope: 'ledger' });
    }
    ioc.reweigh(incremental.values());
  }
  const replayed = ioc.replayChain(blocks);

  for (const [key, ind] of replayed) {
    const other = incremental.get(key);
    assert.deepEqual(
      [other.score, other.status, other.weightedConfirmations, other.weightedDisputes],
      [ind.score, ind.status, ind.weightedConfirmations, ind.weightedDisputes],
      key,
    );
  }
});

test('no feedback loop: reweighing settled state changes nothing', () => {
  const state = ioc.replayChain([history(), { index: 2, transactions: [submit(dave, 'y.example'), vote(mallory, 'y.example', 'dispute')] }]);
  assert.equal(ioc.reweigh(state.values()).changed.length, 0);
});
