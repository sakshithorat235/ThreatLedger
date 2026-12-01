// End-to-end API tests against a real node process and MongoDB.
// Requires MongoDB (TEST_MONGO_URI, default mongodb://127.0.0.1:27027);
// the suite is skipped cleanly when it is not reachable.

const test = require('node:test');
const assert = require('node:assert/strict');
const { TestNode, mongoUnavailable, waitFor } = require('./helpers/harness');

const PORT = Number(process.env.TEST_API_PORT) || 5401;

test('ThreatLedger node API', { timeout: 120000 }, async (t) => {
  const reason = await mongoUnavailable();
  if (reason) return t.skip(reason);

  const node = new TestNode({ port: PORT, name: 'API Test Org', suite: 'api' });
  await node.start();
  t.after(async () => {
    if (process.exitCode && process.exitCode !== 0) console.log(node.dumpLogs());
    await node.destroy();
  });

  // ---------------------------------------------------------------- auth
  await t.test('public endpoints respond without a token', async () => {
    const health = await node.get('/health', { token: null });
    assert.equal(health.status, 200);
    assert.equal(health.body.database, 'connected');
    const info = await node.get('/node', { token: null });
    assert.equal(info.status, 200);
    assert.equal(info.body.data.name, 'API Test Org');
  });

  await t.test('registration validates input', async () => {
    const short = await node.post('/auth/register', { name: 'X', email: 'x@test.local', password: 'short' }, { token: null });
    assert.equal(short.status, 400);
    const badEmail = await node.post('/auth/register', { name: 'X', email: 'not-an-email', password: 'long-enough-pw' }, { token: null });
    assert.equal(badEmail.status, 400);
  });

  await t.test('first user becomes admin and receives a JWT', async () => {
    const res = await node.signUp('Ada Admin', 'ada@test.local', 'correct-horse-battery');
    assert.equal(res.user.role, 'admin');
    assert.match(res.token, /^[\w-]+\.[\w-]+\.[\w-]+$/);
    assert.equal(res.user.password, undefined, 'password hash must never be returned');
  });

  await t.test('second user is not an admin', async () => {
    const res = await node.post('/auth/register', { name: 'Ben', email: 'ben@test.local', password: 'another-password' }, { token: null });
    assert.equal(res.status, 201);
    assert.notEqual(res.body.user.role, 'admin');
  });

  await t.test('duplicate email is rejected (case-insensitive)', async () => {
    const res = await node.post('/auth/register', { name: 'Ada 2', email: 'ADA@test.local', password: 'correct-horse-battery' }, { token: null });
    assert.equal(res.status, 409);
  });

  await t.test('login checks the password', async () => {
    const bad = await node.post('/auth/login', { email: 'ada@test.local', password: 'wrong-password' }, { token: null });
    assert.equal(bad.status, 401);
    const unknown = await node.post('/auth/login', { email: 'nobody@test.local', password: 'whatever-123' }, { token: null });
    assert.equal(unknown.status, 401);
    assert.equal(bad.body.message, unknown.body.message, 'no user-enumeration via error messages');
    const good = await node.post('/auth/login', { email: 'ada@test.local', password: 'correct-horse-battery' }, { token: null });
    assert.equal(good.status, 200);
    assert.ok(good.body.token);
    const me = await node.get('/auth/me', { token: good.body.token });
    assert.equal(me.body.user.email, 'ada@test.local');
  });

  await t.test('private routes require a valid JWT', async () => {
    for (const p of ['/indicators', '/stats', '/network', '/ledger/blocks', '/ledger/verify', '/auth/me']) {
      const none = await node.get(p, { token: null });
      assert.equal(none.status, 401, `${p} without token`);
      const forged = await node.get(p, { token: 'eyJhbGciOiJIUzI1NiJ9.eyJpZCI6IngifQ.invalidsignature' });
      assert.equal(forged.status, 401, `${p} with forged token`);
    }
    const write = await node.post('/indicators', { value: '203.0.113.1' }, { token: null });
    assert.equal(write.status, 401);
  });

  // ---------------------------------------------------------- indicators
  await t.test('invalid indicators are rejected', async () => {
    const junk = await node.post('/indicators', { value: 'definitely not an ioc' });
    assert.equal(junk.status, 400);
    const badIp = await node.post('/indicators', { value: '999.1.1.1', type: 'ipv4' });
    assert.equal(badIp.status, 400);
    const badSev = await node.post('/indicators', { value: '203.0.113.9', severity: 'Apocalyptic' });
    assert.equal(badSev.status, 400);
  });

  let urlIndicator;
  await t.test('defanged submission is refanged, signed and sealed into a block', async () => {
    const res = await node.post('/indicators', {
      value: 'hxxps://evil-login[.]example/path',
      threatType: 'phishing',
      severity: 'High',
      confidence: 80,
      tags: 'test, credential-harvesting',
      description: 'integration test indicator',
    });
    assert.ok([201, 202].includes(res.status), `unexpected ${res.status} ${JSON.stringify(res.body)}`);
    urlIndicator = await node.waitForIndicator('https://evil-login.example/path');
    assert.equal(urlIndicator.type, 'url');
    assert.equal(urlIndicator.scope, 'ledger');
    assert.equal(urlIndicator.status, 'active');
    assert.deepEqual(urlIndicator.tags, ['test', 'credential-harvesting']);
    assert.ok(urlIndicator.blockIndex >= 1);
  });

  await t.test('detail exposes verified on-chain provenance', async () => {
    const res = await node.get(`/indicators/${urlIndicator.key}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.provenance.length, 1);
    const [p] = res.body.provenance;
    assert.equal(p.type, 'INDICATOR_SUBMIT');
    assert.equal(p.signatureValid, true);
    assert.equal(p.blockIndex, urlIndicator.blockIndex);
    assert.equal(res.body.permissions.canVote, false, 'reporter cannot vote on its own indicator');
    assert.equal(res.body.permissions.canRevoke, true);
  });

  await t.test('reporting organisation cannot vote on its own indicator', async () => {
    const res = await node.post(`/indicators/${urlIndicator.key}/vote`, { verdict: 'confirm' });
    assert.equal(res.status, 400);
    const bad = await node.post(`/indicators/${urlIndicator.key}/vote`, { verdict: 'maybe' });
    assert.equal(bad.status, 400);
  });

  await t.test('lookup extracts and matches observables', async () => {
    const res = await node.post('/indicators/lookup', { text: 'GET hxxps://evil-login[.]example/path from 198.51.100.200 foo' });
    assert.equal(res.status, 200);
    assert.equal(res.body.matched, 1);
    const hit = res.body.results.find((r) => r.match);
    assert.equal(hit.match.key, urlIndicator.key);
    assert.equal(res.body.results.find((r) => r.input === 'foo').type, null);
  });

  await t.test('exports STIX 2.1 and CSV', async () => {
    const stix = await node.get('/indicators/export?format=stix');
    assert.equal(stix.status, 200);
    assert.equal(stix.body.type, 'bundle');
    const obj = stix.body.objects.find((o) => o.name === 'https://evil-login.example/path');
    assert.equal(obj.pattern, "[url:value = 'https://evil-login.example/path']");
    assert.equal(obj.spec_version, '2.1');
    const csv = await node.request('GET', '/indicators/export?format=csv', { raw: true });
    assert.equal(csv.status, 200);
    assert.match(csv.headers.get('content-type'), /text\/csv/);
    const text = await csv.text();
    assert.match(text.split('\n')[0], /^type,value,threatType,severity,tlp/);
    assert.match(text, /evil-login\.example/);
  });

  await t.test('TLP:RED indicators stay private and never reach the chain', async () => {
    const res = await node.post('/indicators', { value: '192.0.2.250', tlp: 'RED', severity: 'Critical', threatType: 'apt' });
    assert.equal(res.status, 201);
    assert.equal(res.body.scope, 'private');
    const list = await node.get('/indicators?scope=private');
    assert.ok(list.body.data.some((i) => i.value === '192.0.2.250'));
    // Give the sealer a few cycles, then confirm the value appears in no block.
    await new Promise((r) => setTimeout(r, 1500));
    const chain = await node.chain();
    assert.ok(!JSON.stringify(chain).includes('192.0.2.250'), 'TLP:RED value leaked onto the ledger');
  });

  await t.test('bulk import accepts valid lines and reports rejected ones', async () => {
    const res = await node.post('/indicators/bulk', {
      text: '# comment\n203.0.113.77\nnot-an-ioc\n203.0.113.77\nCVE-2021-44228',
      defaults: { severity: 'Medium', threatType: 'scanner' },
    });
    assert.equal(res.status, 202);
    assert.equal(res.body.accepted.length, 2);
    assert.equal(res.body.rejected.length, 2);
    await node.waitForIndicator('CVE-2021-44228');
  });

  await t.test('revocation: unknown → 404, origin → revoked on ledger', async () => {
    const missing = await node.post(`/indicators/${'0'.repeat(64)}/revoke`, { reason: 'x' });
    assert.equal(missing.status, 404);
    const res = await node.post(`/indicators/${urlIndicator.key}/revoke`, { reason: 'test cleanup' });
    assert.equal(res.status, 202);
    const revoked = await node.waitForIndicator('https://evil-login.example/path', { predicate: (i) => i.status === 'revoked' });
    assert.equal(revoked.status, 'revoked');
    const again = await node.post(`/indicators/${urlIndicator.key}/vote`, { verdict: 'confirm' });
    assert.equal(again.status, 400);
  });

  // -------------------------------------------------------------- ledger
  await t.test('stats summarise the ledger', async () => {
    const res = await node.get('/stats');
    assert.equal(res.status, 200);
    assert.ok(res.body.data.totals.blocks >= 2);
    assert.equal(res.body.data.totals.private, 1);
    assert.equal(res.body.data.timeline.length, 14);
  });

  await t.test('full chain verification passes on an untouched ledger', async () => {
    const res = await node.get('/ledger/verify');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.valid, true);
    assert.ok(res.body.data.height >= 2);
  });

  await t.test('TAMPER: editing a stored transaction is detected', async () => {
    const db = await node.db();
    const blocks = db.collection('blocks');
    const target = await blocks.findOne({ index: urlIndicator.blockIndex });
    const tx = target.transactions.find((x) => x.type === 'INDICATOR_SUBMIT');
    const original = tx.payload.severity;

    // Attacker with database access silently downgrades the severity.
    await blocks.updateOne(
      { index: target.index },
      { $set: { 'transactions.$[t].payload.severity': 'Low' } },
      { arrayFilters: [{ 't.id': tx.id }] },
    );
    try {
      const verify = await node.get('/ledger/verify');
      assert.equal(verify.body.data.valid, false);
      assert.equal(verify.body.data.at, target.index);
      assert.match(verify.body.data.reason, /hash mismatch/);

      const block = await node.get(`/ledger/blocks/${target.index}`);
      const view = block.body.data.transactions.find((x) => x.id === tx.id);
      assert.equal(view.signatureValid, false, 'block explorer flags the tampered transaction');
    } finally {
      await blocks.updateOne(
        { index: target.index },
        { $set: { 'transactions.$[t].payload.severity': original } },
        { arrayFilters: [{ 't.id': tx.id }] },
      );
    }
    const restored = await node.get('/ledger/verify');
    assert.equal(restored.body.data.valid, true);
  });

  await t.test('TAMPER: rewriting a block header breaks the hash link', async () => {
    const db = await node.db();
    const blocks = db.collection('blocks');
    const original = await blocks.findOne({ index: 1 });
    await blocks.updateOne({ index: 1 }, { $set: { timestamp: original.timestamp + 1 } });
    try {
      const verify = await node.get('/ledger/verify');
      assert.equal(verify.body.data.valid, false);
      assert.equal(verify.body.data.at, 1);
    } finally {
      await blocks.updateOne({ index: 1 }, { $set: { timestamp: original.timestamp } });
    }
  });

  await t.test('state is rebuilt from the chain after restart', async () => {
    const before = await node.get('/stats');
    await node.stop();
    await node.start();
    const login = await node.post('/auth/login', { email: 'ada@test.local', password: 'correct-horse-battery' }, { token: null });
    node.token = login.body.token;
    const after = await waitFor(async () => (await node.get('/stats')).body.data, { label: 'stats after restart' });
    assert.equal(after.totals.indicators, before.body.data.totals.indicators);
    assert.equal(after.totals.blocks, before.body.data.totals.blocks);
    assert.equal((await node.get('/ledger/verify')).body.data.valid, true);
  });
});
