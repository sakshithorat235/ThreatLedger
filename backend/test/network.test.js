// Multi-node tests: block propagation, cross-organisation voting, fork
// resolution under concurrent sealing, and offline catch-up.
// Requires MongoDB; skipped cleanly when it is not reachable.

const test = require('node:test');
const assert = require('node:assert/strict');
const { startNetwork, allTipsEqual, mongoUnavailable, waitFor, sleep } = require('./helpers/harness');

const BASE_PORT = Number(process.env.TEST_NETWORK_PORT) || 5402;

test('ThreatLedger peer-to-peer network', { timeout: 240000 }, async (t) => {
  const reason = await mongoUnavailable();
  if (reason) return t.skip(reason);

  const nodes = await startNetwork({
    basePort: BASE_PORT,
    count: 3,
    suite: 'net',
    names: ['Alpha Bank SOC', 'Bravo CERT', 'Charlie ISAC'],
  });
  const [a, b, c] = nodes;
  let failed = false;
  t.after(async () => {
    if (failed) for (const n of nodes) console.log(n.dumpLogs());
    await Promise.all(nodes.map((n) => n.destroy()));
  });

  const step = async (name, fn) => {
    await t.test(name, async () => {
      try {
        await fn();
      } catch (err) {
        failed = true;
        throw err;
      }
    });
  };

  await step('nodes discover each other and share genesis', async () => {
    await Promise.all(nodes.map((n) => n.signUp()));
    await waitFor(async () => (await Promise.all(nodes.map((n) => n.info()))).every((i) => i.peers.length === 2), {
      label: 'full mesh',
    });
    const infos = await Promise.all(nodes.map((n) => n.info()));
    assert.ok(infos.every((i) => i.height === 0 && i.tipHash === infos[0].tipHash), 'identical genesis');
    assert.equal(new Set(infos.map((i) => i.nodeId)).size, 3, 'distinct node identities');
  });

  await step('a block sealed on one node propagates to every peer', async () => {
    await a.post('/indicators', { value: 'alpha-phish.example', threatType: 'phishing', severity: 'High' });
    const [onB, onC] = await Promise.all([b.waitForIndicator('alpha-phish.example'), c.waitForIndicator('alpha-phish.example')]);
    assert.equal(onB.origin.nodeName, 'Alpha Bank SOC');
    assert.equal(onC.origin.nodeName, 'Alpha Bank SOC');
    await waitFor(() => allTipsEqual(nodes), { label: 'tips to converge' });
  });

  await step('votes from other organisations update trust everywhere', async () => {
    const ind = await b.waitForIndicator('alpha-phish.example');
    const before = ind.score;
    assert.equal((await b.post(`/indicators/${ind.key}/vote`, { verdict: 'confirm', comment: 'seen too' })).status, 202);
    assert.equal((await c.post(`/indicators/${ind.key}/vote`, { verdict: 'confirm' })).status, 202);
    const onA = await a.waitForIndicator('alpha-phish.example', { predicate: (i) => i.confirmations === 2 });
    assert.equal(onA.status, 'verified');
    assert.ok(onA.score > before);
  });

  await step('independent reports of the same IOC corroborate instead of duplicating', async () => {
    await c.post('/indicators', { value: 'alpha-phish.example', threatType: 'phishing', severity: 'Critical' });
    const merged = await a.waitForIndicator('alpha-phish.example', { predicate: (i) => i.severity === 'Critical' });
    const detail = await a.get(`/indicators/${merged.key}`);
    assert.deepEqual(detail.body.data.reporters.map((r) => r.nodeName).sort(), ['Alpha Bank SOC', 'Charlie ISAC']);
    // Charlie switched from voter to reporter, so its vote no longer counts.
    assert.equal(detail.body.data.confirmations, 1);
  });

  await step('concurrent sealing forks resolve to one chain with no lost transactions', async () => {
    const values = [];
    // Fire submissions on all three nodes at once, several rounds, so nodes
    // seal competing blocks at the same height.
    for (let round = 0; round < 4; round++) {
      await Promise.all(
        nodes.map((n, i) => {
          const v = `fork-r${round}-n${i}.example`;
          values.push(v);
          return n.post('/indicators', { value: v, threatType: 'c2', severity: 'Medium' });
        }),
      );
      await sleep(120);
    }
    const tip = await waitFor(
      async () => {
        const chains = await Promise.all(nodes.map((n) => n.chain()));
        const complete = chains.every((ch) => {
          const text = JSON.stringify(ch);
          return values.every((v) => text.includes(v));
        });
        return complete ? allTipsEqual(nodes) : null;
      },
      { timeoutMs: 45000, label: 'every submission sealed and all tips equal' },
    );
    for (const n of nodes) {
      const chain = await n.chain();
      const text = JSON.stringify(chain);
      for (const v of values) assert.ok(text.includes(v), `${v} missing from ${n.name}'s chain`);
      const ids = chain.flatMap((blk) => blk.transactions.map((tx) => tx.id));
      assert.equal(new Set(ids).size, ids.length, `duplicate transaction on ${n.name}'s chain`);
      assert.equal((await n.get('/ledger/verify')).body.data.valid, true);
    }
    const forks = nodes.flatMap((n) => n.logs.filter((l) => l.includes('adopted chain')));
    t.diagnostic(`converged at height ${tip.height}; chain switches observed: ${forks.length}`);
  });

  await step('an offline node catches up when it returns', async () => {
    await c.stop();
    await a.post('/indicators', { value: '198.51.100.123', threatType: 'botnet', severity: 'High' });
    await b.post('/indicators', { value: 'CVE-2024-3400', threatType: 'exploit', severity: 'Critical' });
    await a.waitForIndicator('198.51.100.123');
    await a.waitForIndicator('CVE-2024-3400');
    const peerView = await waitFor(
      async () => (await a.get('/network')).body.data.peers.find((p) => p.name === 'Charlie ISAC' && p.status === 'offline'),
      { label: 'Charlie marked offline' },
    );
    assert.equal(peerView.status, 'offline');

    await c.start();
    await c.waitForIndicator('198.51.100.123', { timeoutMs: 30000 });
    await c.waitForIndicator('CVE-2024-3400', { timeoutMs: 30000 });
    await waitFor(() => allTipsEqual(nodes), { timeoutMs: 30000, label: 'tips to converge after catch-up' });
    assert.equal((await c.get('/ledger/verify')).body.data.valid, true);
  });

  await step('a node rejects a forged block pushed by a peer', async () => {
    const chain = await a.chain();
    const tip = chain[chain.length - 1];
    const forged = structuredClone(tip);
    forged.index = tip.index + 1;
    forged.prevHash = tip.hash;
    forged.hash = 'f'.repeat(64);
    const res = await fetch(`${b.url}/api/p2p/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ block: forged }),
    }).then((r) => r.json());
    assert.equal(res.status, 'invalid');
    assert.equal((await b.info()).tipHash, tip.hash);
  });
});
