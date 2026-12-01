// Integration test: review workflow and role management against a real
// MongoDB (TEST_MONGO_URI, default the dev container on 27027). Skipped when
// MongoDB is not reachable.

const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const { createApp } = require('../server');
const { Ledger } = require('../services/ledger');
const { createAuth } = require('../middleware/auth');
const { generateKeyPair, fingerprint } = require('../lib/crypto');
const Block = require('../models/block');
const Indicator = require('../models/indicator');
const Submission = require('../models/submission');

const MONGO = (process.env.TEST_MONGO_URI || 'mongodb://127.0.0.1:27027').replace(/\/+$/, '');
const DB = `tl_test_reviews_${process.pid}_${Date.now()}`;

let server;
let base;
let ledger;
let available = true;

test.before(async () => {
  try {
    await mongoose.connect(`${MONGO}/${DB}`, { serverSelectionTimeoutMS: 2000 });
  } catch {
    available = false;
    return;
  }
  const keys = generateKeyPair();
  const identity = { ...keys, name: 'Test Node', nodeId: fingerprint(keys.publicKey) };
  ledger = new Ledger({ identity, blockIntervalMs: 60000 });
  await ledger.init();
  const network = { self: 'http://test', peers: new Map(), listPeers: () => [], info: () => ({}), broadcastBlock() {}, lastSync: null };
  ledger.attachNetwork(network);
  const anchor = { enabled: false, start: async () => {}, stop() {}, status: () => ({ enabled: false }) };
  const app = createApp({ ledger, network, identity, auth: createAuth('test-secret'), anchor, startedAt: Date.now() });
  await new Promise((resolve) => {
    server = app.listen(0, resolve);
  });
  base = `http://127.0.0.1:${server.address().port}/api`;
});

test.after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  if (available) {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
});

async function call(path, { method = 'GET', body, token } = {}) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

async function register(name, email) {
  const res = await call('/auth/register', { method: 'POST', body: { name, email, password: 'password123' } });
  assert.equal(res.status, 201, res.body.message);
  return res.body;
}

test('review workflow and role management', async (t) => {
  if (!available) return t.skip('MongoDB not reachable');

  const admin = await register('Ada Admin', 'ada@test.example');
  const analyst = await register('Ana Analyst', 'ana@test.example');
  const rev = await register('Rex Reviewer', 'rex@test.example');
  assert.equal(admin.user.role, 'admin', 'first user on a node is admin');
  assert.equal(analyst.user.role, 'analyst');

  await t.test('only admins manage users; role rules enforced', async () => {
    assert.equal((await call('/users', { token: analyst.token })).status, 403);
    const list = await call('/users', { token: admin.token });
    assert.equal(list.status, 200);
    assert.equal(list.body.data.length, 3);

    const self = await call(`/users/${admin.user.id}`, { method: 'PATCH', token: admin.token, body: { role: 'analyst' } });
    assert.equal(self.status, 400, 'cannot change own role');
    const bad = await call(`/users/${rev.user.id}`, { method: 'PATCH', token: admin.token, body: { role: 'root' } });
    assert.equal(bad.status, 400);

    // Role changes apply immediately, without signing in again.
    const promote = await call(`/users/${rev.user.id}`, { method: 'PATCH', token: admin.token, body: { role: 'reviewer' } });
    assert.equal(promote.status, 200);
    assert.equal(promote.body.data.role, 'reviewer');
  });

  let pendingId;
  await t.test('analyst submissions go to the review queue', async () => {
    const res = await call('/indicators', {
      method: 'POST',
      token: analyst.token,
      body: { value: 'hxxp://phish[.]example/login', threatType: 'phishing', severity: 'Medium' },
    });
    assert.equal(res.status, 202);
    assert.equal(res.body.scope, 'review');
    pendingId = res.body.submissionId;
    assert.equal(ledger.pending().length, 0, 'nothing is signed before review');

    const mine = await call('/reviews?status=pending', { token: analyst.token });
    assert.equal(mine.body.data.length, 1);
    assert.equal((await call('/reviews/count', { token: rev.token })).body.pending, 1);
  });

  await t.test('analysts cannot approve', async () => {
    const res = await call(`/reviews/${pendingId}/approve`, { method: 'POST', token: analyst.token, body: {} });
    assert.equal(res.status, 403);
  });

  await t.test('reviewer approval signs the record onto the chain', async () => {
    const res = await call(`/reviews/${pendingId}/approve`, {
      method: 'POST',
      token: rev.token,
      body: { note: 'Confirmed in proxy logs', overrides: { severity: 'Critical' } },
    });
    assert.equal(res.status, 200, res.body.message);
    assert.equal(res.body.data.status, 'approved');
    assert.ok(res.body.data.txId);

    const again = await call(`/reviews/${pendingId}/approve`, { method: 'POST', token: rev.token, body: {} });
    assert.equal(again.status, 409, 'cannot approve twice');

    const block = await ledger.seal();
    assert.ok(block, 'a block was sealed');
    const tx = block.transactions.find((x) => x.id === res.body.data.txId);
    assert.equal(tx.author.name, 'Ana Analyst');
    assert.equal(tx.author.approvedBy, 'Rex Reviewer');

    const ind = await Indicator.findOne({ key: res.body.data.key, scope: 'ledger' }).lean();
    assert.equal(ind.severity, 'Critical', 'reviewer overrides are applied');
    assert.equal(await Block.countDocuments(), 2);
  });

  await t.test('rejection requires a note', async () => {
    const sub = await call('/indicators', { method: 'POST', token: analyst.token, body: { value: '203.0.113.99', threatType: 'scanner' } });
    const id = sub.body.submissionId;
    assert.equal((await call(`/reviews/${id}/reject`, { method: 'POST', token: rev.token, body: {} })).status, 400);
    const ok = await call(`/reviews/${id}/reject`, { method: 'POST', token: rev.token, body: { note: 'Benign CDN address' } });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.data.status, 'rejected');
    const history = await call('/reviews?status=rejected', { token: analyst.token });
    assert.equal(history.body.data[0].reviewNote, 'Benign CDN address');
  });

  await t.test('reviewer submissions publish directly and are audited', async () => {
    const res = await call('/indicators', { method: 'POST', token: rev.token, body: { value: 'evil-c2.example', threatType: 'c2' } });
    assert.equal(res.status, 202);
    assert.equal(res.body.scope, 'ledger');
    const audit = await Submission.findById(res.body.submissionId).lean();
    assert.equal(audit.status, 'approved');
    assert.equal(audit.autoApproved, true);
  });

  await t.test('demoting an admin takes effect immediately', async () => {
    // Promote the reviewer to admin, then let them demote the original admin.
    await call(`/users/${rev.user.id}`, { method: 'PATCH', token: admin.token, body: { role: 'admin' } });
    const demote = await call(`/users/${admin.user.id}`, { method: 'PATCH', token: rev.token, body: { role: 'analyst' } });
    assert.equal(demote.status, 200);
    assert.equal((await call('/users', { token: admin.token })).status, 403, 'demoted admin loses access immediately');
  });
});
