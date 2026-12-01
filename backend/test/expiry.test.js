// Indicator expiry and score decay.

const test = require('node:test');
const assert = require('node:assert/strict');

const { generateKeyPair, fingerprint } = require('../lib/crypto');
const chain = require('../lib/chain');
const ioc = require('../lib/indicators');

const DAY = 24 * 60 * 60 * 1000;
const T0 = Date.UTC(2026, 0, 1);

function identity(name) {
  const keys = generateKeyPair();
  return { ...keys, name, nodeId: fingerprint(keys.publicKey) };
}

const alice = identity('Alice Bank SOC');
const bob = identity('Bob CERT');
const carol = identity('Carol ISAC');

function submitTx(id, value, at, extra = {}) {
  const check = ioc.validateSubmission({ value, severity: 'High', threatType: 'c2', confidence: 80, ...extra });
  assert.ok(check.ok, check.error);
  return chain.createTx({ type: 'INDICATOR_SUBMIT', payload: check.value, author: { name: 'analyst' } }, id, at);
}

function voteTx(id, key, verdict, at) {
  return chain.createTx({ type: 'INDICATOR_VOTE', payload: { key, verdict }, author: { name: 'x' } }, id, at);
}

test('validDays: optional, validated, and left out of the payload when not given', () => {
  assert.equal('validDays' in ioc.validateSubmission({ value: '203.0.113.7' }).value, false);
  assert.equal('validDays' in ioc.validateSubmission({ value: '203.0.113.7', validDays: '' }).value, false);
  assert.equal(ioc.validateSubmission({ value: '203.0.113.7', validDays: '14' }).value.validDays, 14);
  assert.equal(ioc.validateSubmission({ value: '203.0.113.7', validDays: 0 }).ok, false);
  assert.equal(ioc.validateSubmission({ value: '203.0.113.7', validDays: 2.5 }).ok, false);
  assert.equal(ioc.validateSubmission({ value: '203.0.113.7', validDays: ioc.MAX_TTL_DAYS + 1 }).ok, false);
});

test('expiresAt uses the per-type default, or the analyst override', () => {
  const ip = ioc.applyTransaction(null, submitTx(alice, '203.0.113.7', T0), 1);
  assert.equal(ip.ttlDays, ioc.DEFAULT_TTL_DAYS.ipv4);
  assert.equal(ip.expiresAt, T0 + 30 * DAY);

  const hash = ioc.applyTransaction(null, submitTx(alice, 'd41d8cd98f00b204e9800998ecf8427e', T0), 1);
  assert.equal(hash.expiresAt, T0 + 365 * DAY);

  const custom = ioc.applyTransaction(null, submitTx(alice, 'evil.example.com', T0, { validDays: 7 }), 1);
  assert.equal(custom.expiresAt, T0 + 7 * DAY);
});

test('expiry is deterministic: replaying the chain gives the same expiresAt', () => {
  const t1 = submitTx(alice, 'evil.example.com', T0);
  const key = ioc.indicatorKey('domain', 'evil.example.com');
  const t2 = voteTx(bob, key, 'confirm', T0 + 10 * DAY);
  const blocks = [{ index: 1, transactions: [t1] }, { index: 2, transactions: [t2] }];
  const a = ioc.replayChain(blocks).get(key);
  const b = ioc.replayChain(structuredClone(blocks)).get(key);
  assert.equal(a.expiresAt, b.expiresAt);
  assert.equal(a.expiresAt, T0 + 10 * DAY + 90 * DAY);
});

test('confirmations and new reports reset the clock; disputes do not', () => {
  let ind = ioc.applyTransaction(null, submitTx(alice, '203.0.113.7', T0), 1);
  const key = ind.key;

  ind = ioc.applyTransaction(ind, voteTx(bob, key, 'dispute', T0 + 20 * DAY), 2);
  assert.equal(ind.expiresAt, T0 + 30 * DAY, 'a dispute must not extend the lifetime');

  ind = ioc.applyTransaction(ind, voteTx(bob, key, 'confirm', T0 + 25 * DAY), 3);
  assert.equal(ind.expiresAt, T0 + 55 * DAY, 'a confirmation resets the clock');

  ind = ioc.applyTransaction(ind, submitTx(carol, '203.0.113.7', T0 + 40 * DAY), 4);
  assert.equal(ind.expiresAt, T0 + 70 * DAY, 'a new report resets the clock');

  // Bob switching his confirm to a dispute removes the activity it gave.
  ind = ioc.applyTransaction(ind, voteTx(bob, key, 'dispute', T0 + 41 * DAY), 5);
  assert.equal(ind.lastActivity, T0 + 40 * DAY);
});

test('the longest lifetime among reporters wins', () => {
  let ind = ioc.applyTransaction(null, submitTx(alice, 'evil.example.com', T0, { validDays: 7 }), 1);
  ind = ioc.applyTransaction(ind, submitTx(bob, 'evil.example.com', T0, { validDays: 60 }), 2);
  assert.equal(ind.ttlDays, 60);
});

test('withFreshness: score fades to half at expiry, then status becomes expired', () => {
  const ind = ioc.applyTransaction(null, submitTx(alice, '203.0.113.7', T0), 1);
  const base = ind.score;

  const fresh = ioc.withFreshness(ind, T0);
  assert.equal(fresh.score, base);
  assert.equal(fresh.freshness, 100);
  assert.equal(fresh.status, 'active');
  assert.equal(fresh.expired, false);

  const half = ioc.withFreshness(ind, T0 + 15 * DAY);
  assert.equal(half.freshness, 75);
  assert.equal(half.score, Math.round(base * 0.75));
  assert.equal(half.baseScore, base);

  const gone = ioc.withFreshness(ind, T0 + 30 * DAY);
  assert.equal(gone.status, 'expired');
  assert.equal(gone.expired, true);
  assert.equal(gone.score, Math.round(base * 0.5));

  // The stored record is not modified.
  assert.equal(ind.score, base);
  assert.equal(ind.status, 'active');
});

test('withFreshness: revoked stays revoked even after expiry', () => {
  let ind = ioc.applyTransaction(null, submitTx(alice, '203.0.113.7', T0), 1);
  ind = ioc.applyTransaction(
    ind,
    chain.createTx({ type: 'INDICATOR_REVOKE', payload: { key: ind.key, reason: 'fp' }, author: { name: 'x' } }, alice, T0 + DAY),
    2,
  );
  assert.equal(ioc.withFreshness(ind, T0 + 100 * DAY).status, 'revoked');
});

test('withFreshness: records stored before expiry existed fall back to lastSeen + default', () => {
  const legacy = { key: 'k', type: 'ipv4', score: 80, status: 'verified', firstSeen: T0, lastSeen: T0 };
  const view = ioc.withFreshness(legacy, T0 + 31 * DAY);
  assert.equal(view.expiresAt, T0 + 30 * DAY);
  assert.equal(view.status, 'expired');
});

test('exports carry the expiry date', () => {
  const ind = ioc.withFreshness(ioc.applyTransaction(null, submitTx(alice, 'evil.example.com', T0), 1), T0);
  const stix = ioc.toStixBundle([ind]).objects[0];
  assert.equal(stix.valid_until, new Date(T0 + 90 * DAY).toISOString());
  assert.ok(stix.valid_until > stix.valid_from);
  const csv = ioc.toCsv([ind]).split('\n');
  assert.ok(csv[0].endsWith(',expiresAt'));
  assert.ok(csv[1].endsWith(new Date(T0 + 90 * DAY).toISOString()));
});
