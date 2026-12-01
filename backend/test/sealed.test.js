// Encrypted TLP:AMBER sharing: crypto, key exchange, ledger records and views.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const cryptoLib = require('../lib/crypto');
const chain = require('../lib/chain');
const ioc = require('../lib/indicators');
const { loadIdentity } = require('../services/identity');
const { Network } = require('../services/network');
const { buildSealedPayload, viewFor, SealError } = require('../services/sealed');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-sealed-'));
const alice = loadIdentity({ dataDir: tmp, port: 7001, nodeName: 'Alice Bank SOC' });
const bob = loadIdentity({ dataDir: tmp, port: 7002, nodeName: 'Bob CERT' });
const carol = loadIdentity({ dataDir: tmp, port: 7003, nodeName: 'Carol ISAC' });

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const asRecipient = (id) => ({ nodeId: id.nodeId, encryptionKey: id.encryptionPublicKey });

// Alice's view of the network: Bob and Carol are known peers.
function networkFor(self, peers) {
  const net = new Network({ config: { nodeUrl: `http://self-${self.nodeId}`, peers: [], heartbeatIntervalMs: 60000 }, identity: self, ledger: { height: 0, tip: { hash: 'x' } } });
  for (const p of peers) {
    const info = new Network({ config: { nodeUrl: `http://${p.nodeId}`, peers: [], heartbeatIntervalMs: 60000 }, identity: p, ledger: { height: 0, tip: { hash: 'x' } } }).info();
    assert.equal(net.upsertPeer(`http://${p.nodeId}`, info), true);
  }
  return net;
}

function submission(extra = {}) {
  const check = ioc.validateSubmission({
    value: '203.0.113.99',
    threatType: 'c2',
    severity: 'Critical',
    confidence: 90,
    tlp: 'AMBER',
    description: 'Beacon seen in incident 42',
    ...extra,
  });
  assert.ok(check.ok, check.error);
  return check.value;
}

test('seal/open: recipients decrypt, others cannot, tampering is detected', () => {
  const secret = { value: 'evil.example', n: 1 };
  const sealed = cryptoLib.seal(secret, [asRecipient(alice), asRecipient(bob)], 'ref-1');

  assert.deepEqual(cryptoLib.open(sealed, bob.nodeId, bob.encryptionPrivateKey, 'ref-1'), secret);
  assert.deepEqual(cryptoLib.open(sealed, alice.nodeId, alice.encryptionPrivateKey, 'ref-1'), secret);
  assert.equal(cryptoLib.open(sealed, carol.nodeId, carol.encryptionPrivateKey, 'ref-1'), null, 'not a recipient');
  assert.ok(!JSON.stringify(sealed).includes('evil.example'), 'no plaintext in the sealed object');

  // Carol copying Bob's wrapped key and using her own private key fails.
  const stolen = { ...sealed, keys: { [carol.nodeId]: sealed.keys[bob.nodeId] } };
  assert.throws(() => cryptoLib.open(stolen, carol.nodeId, carol.encryptionPrivateKey, 'ref-1'));

  // Flipping ciphertext, or moving it to another record (different aad), fails authentication.
  const ct = Buffer.from(sealed.body.ct, 'base64');
  ct[0] ^= 1;
  assert.throws(() => cryptoLib.open({ ...sealed, body: { ...sealed.body, ct: ct.toString('base64') } }, bob.nodeId, bob.encryptionPrivateKey, 'ref-1'));
  assert.throws(() => cryptoLib.open(sealed, bob.nodeId, bob.encryptionPrivateKey, 'ref-2'));
});

test('identity: encryption keys are added to an existing identity without changing the node ID', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-id-'));
  const file = path.join(dir, 'node-7100.identity.json');
  const legacy = cryptoLib.generateKeyPair();
  fs.writeFileSync(file, JSON.stringify(legacy));

  const id = loadIdentity({ dataDir: dir, port: 7100, nodeName: 'Legacy' });
  assert.equal(id.nodeId, cryptoLib.fingerprint(legacy.publicKey));
  assert.ok(id.encryptionPublicKey.includes('PUBLIC KEY'));
  assert.equal(cryptoLib.verify(id.encryptionPublicKey, id.encryptionKeySig, id.publicKey), true);

  const again = loadIdentity({ dataDir: dir, port: 7100, nodeName: 'Legacy' });
  assert.equal(again.encryptionPublicKey, id.encryptionPublicKey, 'keys persist across restarts');
});

test('key exchange: peers accept only encryption keys signed by the node key', () => {
  const net = networkFor(alice, [bob]);
  assert.deepEqual(
    net.recipientDirectory().map((d) => d.nodeId),
    [bob.nodeId],
  );

  // An attacker advertises its own encryption key under Carol's identity,
  // with a signature that is not Carol's.
  const attacker = cryptoLib.generateEncryptionKeyPair();
  const forged = {
    nodeId: carol.nodeId,
    name: carol.name,
    publicKey: carol.publicKey,
    encryptionKey: attacker.publicKey,
    encryptionKeySig: alice.encryptionKeySig,
  };
  net.upsertPeer('http://carol', forged);
  assert.equal(net.recipientDirectory().some((d) => d.nodeId === carol.nodeId), false, 'forged key rejected');
  assert.equal(net.listPeers().find((p) => p.nodeId === carol.nodeId).canReceiveSealed, false);
  assert.ok(!('encryptionKey' in net.listPeers()[0]), 'keys are not exposed in peer listings');
});

test('validation: recipients only for AMBER, must be node IDs', () => {
  assert.deepEqual(submission({ recipients: [bob.nodeId] }).recipients, [bob.nodeId]);
  assert.equal('recipients' in submission({ tlp: 'GREEN', recipients: [bob.nodeId] }), false);
  assert.equal('recipients' in submission({ recipients: [] }), false, 'AMBER without recipients is shared as before');
  assert.equal(ioc.validateSubmission({ value: '203.0.113.99', tlp: 'AMBER', recipients: ['not-a-node'] }).ok, false);
});

test('sealed payload: contains no plaintext, includes the sender, rejects unknown recipients', () => {
  const net = networkFor(alice, [bob, carol]);
  const payload = buildSealedPayload(submission({ recipients: [bob.nodeId] }), alice, net);
  assert.match(payload.ref, /^[a-f0-9]{64}$/);
  assert.deepEqual(
    payload.recipients.map((r) => r.nodeId),
    [alice.nodeId, bob.nodeId],
  );
  const json = JSON.stringify(payload);
  for (const leak of ['203.0.113.99', 'incident 42', 'Critical', ioc.indicatorKey('ipv4', '203.0.113.99')]) {
    assert.ok(!json.includes(leak), `payload leaks "${leak}"`);
  }

  const stranger = loadIdentity({ dataDir: tmp, port: 7009, nodeName: 'Stranger' });
  assert.throws(() => buildSealedPayload(submission({ recipients: [stranger.nodeId] }), alice, net), SealError);
  assert.throws(() => buildSealedPayload(submission({ recipients: [alice.nodeId] }), alice, net), SealError, 'needs another org');
});

function sealedTx(recipients = [bob.nodeId]) {
  const net = networkFor(alice, [bob, carol]);
  const payload = buildSealedPayload(submission({ recipients }), alice, net);
  return chain.createTx({ type: 'INDICATOR_SUBMIT_SEALED', payload, author: { name: 'analyst' } }, alice);
}

test('ledger: sealed transactions are signed, sealed into blocks and verified like any other', () => {
  const tx = sealedTx();
  assert.equal(chain.verifyTx(tx).valid, true);
  const block = chain.createBlock(chain.GENESIS, [tx], alice);
  assert.equal(chain.verifyBlock(block, chain.GENESIS).valid, true);

  const tampered = structuredClone(tx);
  tampered.payload.recipients.push({ nodeId: carol.nodeId, nodeName: carol.name });
  assert.equal(chain.verifyTx(tampered).valid, false, 'recipient list cannot be changed after signing');
});

test('reducer: every node stores the same public record; no votes; only the origin revokes', () => {
  const tx = sealedTx();
  const key = ioc.txIndicatorKey(tx);
  assert.equal(key, tx.payload.ref);

  const blocks = [{ index: 1, transactions: [tx] }];
  const a = ioc.replayChain(blocks).get(key);
  const b = ioc.replayChain(structuredClone(blocks)).get(key);
  assert.deepEqual(a, b, 'identical on every node');
  assert.equal(a.sealed, true);
  assert.equal(a.value, 'encrypted');
  assert.equal(a.tlp, 'AMBER');
  assert.equal(a.status, 'active');
  assert.ok(a.expiresAt > a.firstSeen);

  const vote = chain.createTx({ type: 'INDICATOR_VOTE', payload: { key, verdict: 'confirm' }, author: { name: 'x' } }, carol);
  assert.equal(ioc.applyTransaction(a, vote, 2), null, 'no votes on sealed records');

  const revoke = (id) => chain.createTx({ type: 'INDICATOR_REVOKE', payload: { key, reason: 'fp' }, author: { name: 'x' } }, id);
  assert.equal(ioc.applyTransaction(a, revoke(bob), 2), null);
  assert.equal(ioc.applyTransaction(a, revoke(alice), 2).status, 'revoked');

  assert.equal(ioc.computeReputations([a]).size, 0, 'sealed records do not affect reputation');
});

test('views: recipients see the decrypted indicator, others see only the placeholder', () => {
  const tx = sealedTx([bob.nodeId]);
  const stored = ioc.replayChain([{ index: 1, transactions: [tx] }]).get(tx.payload.ref);

  const forBob = viewFor(stored, bob);
  assert.equal(forBob.unsealed, true);
  assert.equal(forBob.value, '203.0.113.99');
  assert.equal(forBob.severity, 'Critical');
  assert.equal(forBob.description, 'Beacon seen in incident 42');
  assert.equal(forBob.observableKey, ioc.indicatorKey('ipv4', '203.0.113.99'));
  assert.equal(forBob.score, Math.round(0.6 * 90 + 20));
  assert.equal(forBob.sealedPayload, undefined, 'ciphertext is not sent to the browser');

  assert.equal(viewFor(stored, alice).unsealed, true, 'the sender can read its own record');

  const forCarol = viewFor(stored, carol);
  assert.equal(forCarol.unsealed, false);
  assert.equal(forCarol.value, 'encrypted');
  assert.equal(forCarol.severity, null);
  assert.ok(!JSON.stringify(forCarol).includes('203.0.113.99'));

  // Corrupted ciphertext on a recipient node is reported, not shown.
  const broken = structuredClone(stored);
  broken.sealedPayload.body.tag = Buffer.alloc(16).toString('base64');
  const view = viewFor(broken, bob);
  assert.equal(view.unsealed, false);
  assert.ok(view.unsealError);

  // Expiry still works on the decrypted view.
  assert.equal(ioc.withFreshness(forBob, stored.firstSeen).score, forBob.score);
});
