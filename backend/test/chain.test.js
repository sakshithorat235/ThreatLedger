const test = require('node:test');
const assert = require('node:assert/strict');

const { generateKeyPair, fingerprint, canonical } = require('../lib/crypto');
const chain = require('../lib/chain');
const ioc = require('../lib/indicators');

function identity(name) {
  const keys = generateKeyPair();
  return { ...keys, name, nodeId: fingerprint(keys.publicKey) };
}

const alice = identity('Alice Bank SOC');
const bob = identity('Bob CERT');

function submitTx(id, value, extra = {}) {
  const check = ioc.validateSubmission({ value, severity: 'High', threatType: 'c2', ...extra });
  assert.ok(check.ok, check.error);
  return chain.createTx({ type: 'INDICATOR_SUBMIT', payload: check.value, author: { name: 'analyst' } }, id);
}

test('canonical JSON is key-order independent', () => {
  assert.equal(canonical({ b: 1, a: { d: 2, c: 3 } }), canonical({ a: { c: 3, d: 2 }, b: 1 }));
});

test('signed transactions verify and detect tampering', () => {
  const tx = submitTx(alice, '203.0.113.7');
  assert.equal(chain.verifyTx(tx).valid, true);

  const tampered = structuredClone(tx);
  tampered.payload.severity = 'Low';
  assert.equal(chain.verifyTx(tampered).valid, false);

  const forged = structuredClone(tx);
  forged.origin.nodeId = bob.nodeId;
  assert.equal(chain.verifyTx(forged).valid, false);
});

test('blocks link into a valid chain and tampering is caught', () => {
  const b1 = chain.createBlock(chain.GENESIS, [submitTx(alice, '203.0.113.7')], alice);
  const b2 = chain.createBlock(b1, [submitTx(bob, 'evil.example.com')], bob);
  const blocks = [chain.GENESIS, b1, b2];
  assert.deepEqual(chain.validateChain(blocks).valid, true);

  const broken = structuredClone(blocks);
  broken[1].transactions[0].payload.value = '198.51.100.1';
  const res = chain.validateChain(broken);
  assert.equal(res.valid, false);
  assert.equal(res.at, 1);
});

test('a node cannot seal another node\'s transaction', () => {
  const b1 = chain.createBlock(chain.GENESIS, [submitTx(alice, '203.0.113.7')], bob);
  assert.match(chain.verifyBlock(b1, chain.GENESIS).reason, /another node/);
});

test('replayed transactions are rejected', () => {
  const tx = submitTx(alice, '203.0.113.7');
  const b1 = chain.createBlock(chain.GENESIS, [tx], alice);
  const b2 = chain.createBlock(b1, [tx], alice);
  assert.match(chain.validateChain([chain.GENESIS, b1, b2]).reason, /replayed/);
});

test('fork choice prefers longer chains, then the lower tip hash', () => {
  assert.equal(chain.isBetterChain({ height: 3, tipHash: 'f' }, { height: 2, tipHash: '0' }), true);
  assert.equal(chain.isBetterChain({ height: 2, tipHash: 'a' }, { height: 2, tipHash: 'b' }), true);
  assert.equal(chain.isBetterChain({ height: 2, tipHash: 'b' }, { height: 2, tipHash: 'a' }), false);
});

test('merkle root changes with any transaction id', () => {
  assert.notEqual(chain.merkleRoot(['a', 'b', 'c']), chain.merkleRoot(['a', 'b', 'd']));
  assert.equal(chain.merkleRoot(['a']), 'a');
});

test('IOC detection, refanging and normalisation', () => {
  assert.equal(ioc.detectType('hxxps://bad[.]example[.]com/login'), 'url');
  assert.equal(ioc.detectType('203.0.113[.]9'), 'ipv4');
  assert.equal(ioc.detectType('2001:db8::1'), 'ipv6');
  assert.equal(ioc.detectType('cve-2021-44228'), 'cve');
  assert.equal(ioc.detectType('d41d8cd98f00b204e9800998ecf8427e'), 'md5');
  assert.equal(ioc.detectType('Phish[@]example.com'), 'email');
  assert.equal(ioc.detectType('Evil.Example.COM'), 'domain');
  assert.equal(ioc.detectType('not an ioc'), null);
  assert.equal(ioc.normalizeValue('domain', 'Evil.Example.COM'), 'evil.example.com');
  assert.equal(ioc.normalizeValue('cve', 'cve-2021-44228'), 'CVE-2021-44228');
  assert.equal(ioc.validateSubmission({ value: '999.1.1.1', type: 'ipv4' }).ok, false);
});

test('state reducer: corroboration, votes, disputes and revocation', () => {
  const t1 = submitTx(alice, 'evil.example.com', { confidence: 70 });
  let ind = ioc.applyTransaction(null, t1, 1);
  assert.equal(ind.status, 'active');
  const base = ind.score;

  const vote = (id, verdict) =>
    chain.createTx({ type: 'INDICATOR_VOTE', payload: { key: ind.key, verdict }, author: { name: 'x' } }, id);

  // A reporter cannot vote on its own indicator.
  assert.equal(ioc.applyTransaction(ind, vote(alice, 'confirm'), 2), null);

  ind = ioc.applyTransaction(ind, vote(bob, 'confirm'), 2);
  assert.equal(ind.confirmations, 1);
  assert.ok(ind.score > base);

  const carol = identity('Carol ISAC');
  ind = ioc.applyTransaction(ind, submitTx(carol, 'EVIL.example.com', { severity: 'Critical' }), 3);
  assert.equal(ind.reporters.length, 2);
  assert.equal(ind.severity, 'Critical');
  assert.equal(ind.status, 'verified');

  ind = ioc.applyTransaction(ind, vote(bob, 'dispute'), 4);
  assert.equal(ind.confirmations, 0);
  assert.equal(ind.disputes, 1);

  const revokeBy = (id) =>
    chain.createTx({ type: 'INDICATOR_REVOKE', payload: { key: ind.key, reason: 'false positive' }, author: { name: 'x' } }, id);
  assert.equal(ioc.applyTransaction(ind, revokeBy(bob), 5), null);
  assert.equal(ioc.applyTransaction(ind, revokeBy(alice), 5).status, 'revoked');
});

test('STIX export produces valid patterns', () => {
  const ind = ioc.applyTransaction(null, submitTx(alice, "evil.example.com"), 1);
  const bundle = ioc.toStixBundle([ind]);
  assert.equal(bundle.type, 'bundle');
  assert.equal(bundle.objects[0].pattern, "[domain-name:value = 'evil.example.com']");
});
