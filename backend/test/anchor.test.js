const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');

const { toBytes32, fromBytes32, pickAnchorTarget, coveringAnchor, checkIntegrity, matchingAnchors, DEV_MNEMONIC } = require('../lib/anchoring');

const h = (c) => c.repeat(64);

test('bytes32 conversion round-trips ledger hashes', () => {
  const hash = 'ab'.repeat(32);
  assert.equal(toBytes32(hash), `0x${hash}`);
  assert.equal(fromBytes32(toBytes32(hash)), hash);
  assert.throws(() => toBytes32('xyz'));
});

test('anchor target trails the tip by the configured depth and skips covered heights', () => {
  assert.equal(pickAnchorTarget(10, 1, null), 9);
  assert.equal(pickAnchorTarget(10, 0, null), 10);
  assert.equal(pickAnchorTarget(1, 1, null), null); // never anchor genesis
  assert.equal(pickAnchorTarget(10, 1, 9), null);
  assert.equal(pickAnchorTarget(10, 1, 7), 9);
});

test('a block is covered by the earliest confirmed anchor at or above it', () => {
  const anchors = [
    { height: 5, status: 'confirmed', blockHash: h('5') },
    { height: 9, status: 'confirmed', blockHash: h('9') },
    { height: 7, status: 'pending', blockHash: h('7') },
  ];
  assert.equal(coveringAnchor(anchors, 3).height, 5);
  assert.equal(coveringAnchor(anchors, 6).height, 9);
  assert.equal(coveringAnchor(anchors, 10), null);
});

test('integrity check flags rewritten history', () => {
  const anchors = [
    { height: 2, status: 'confirmed', blockHash: h('a') },
    { height: 4, status: 'confirmed', blockHash: h('b') },
    { height: 8, status: 'confirmed', blockHash: h('c') },
  ];
  const ok = checkIntegrity(anchors, new Map([[2, h('a')], [4, h('b')]]), 5);
  assert.equal(ok.status, 'ok');
  assert.equal(ok.matched, 2);
  assert.equal(ok.ahead, 1);

  const tampered = checkIntegrity(anchors, new Map([[2, h('a')], [4, h('d')]]), 5);
  assert.equal(tampered.status, 'mismatch');
  assert.deepEqual(tampered.mismatches.map((m) => m.height), [4]);

  assert.equal(checkIntegrity([], new Map(), 3).status, 'unverified');
});

test('untrusted anchors cannot raise alarms, block anchoring, or act as proofs', () => {
  const local = new Map([[2, h('a')], [4, h('b')]]);
  const anchors = [
    { height: 2, status: 'confirmed', blockHash: h('a'), own: false, submitter: '0xpeer' }, // genuine peer anchor
    { height: 4, status: 'confirmed', blockHash: h('e'), own: false, submitter: '0xstranger' }, // other network / junk
    { height: 2 ** 40, status: 'confirmed', blockHash: h('f'), own: false, submitter: '0xattacker' }, // griefing
  ];
  const trustOwn = (a) => a.own;
  const res = checkIntegrity(anchors, local, 5, trustOwn);
  assert.equal(res.status, 'ok');
  assert.equal(res.matched, 1);
  assert.equal(res.ignored, 2);

  // A submitter corroborated by a matching anchor elsewhere is a consortium
  // member, so its mismatch is a real alarm (node rewrote block #4 locally).
  const peer = [
    { height: 2, status: 'confirmed', blockHash: h('a'), own: false, submitter: '0xpeer' },
    { height: 4, status: 'confirmed', blockHash: h('b'), own: false, submitter: '0xpeer' },
  ];
  const tamperedLocal = new Map([[2, h('a')], [4, h('9')]]);
  const corroborated = new Set(matchingAnchors(peer, tamperedLocal).map((a) => a.submitter));
  assert.equal(checkIntegrity(peer, tamperedLocal, 5, (a) => corroborated.has(a.submitter)).status, 'mismatch');

  // An allow-listed submitter's mismatch does count.
  assert.equal(checkIntegrity(anchors, local, 5, (a) => a.submitter === '0xstranger').status, 'mismatch');

  const matching = matchingAnchors(anchors, local);
  assert.deepEqual(matching.map((a) => a.height), [2]);
  assert.equal(coveringAnchor(matching, 3), null); // junk at height 4 is not a proof
  assert.equal(pickAnchorTarget(5, 1, Math.max(...matching.map((a) => a.height))), 4); // griefing anchor doesn't block us
});

// Integration: only runs when a local EVM chain is reachable on :8545.
test('anchors a hash in the deployed contract on a local chain', async (t) => {
  const rpc = process.env.ANCHOR_TEST_RPC || 'http://127.0.0.1:8545';
  let chainId;
  try {
    const res = await fetch(rpc, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      signal: AbortSignal.timeout(1500),
    });
    chainId = Number(BigInt((await res.json()).result));
  } catch {
    t.skip(`no local chain at ${rpc}`);
    return;
  }
  if (chainId !== 31337) {
    t.skip(`chain ${chainId} is not a local dev chain`);
    return;
  }

  const { ethers } = require('ethers');
  const artifact = require(path.join(__dirname, '..', 'lib', 'anchor-artifact.json'));
  const provider = new ethers.JsonRpcProvider(rpc, chainId, { staticNetwork: ethers.Network.from(chainId) });
  // Dev account 9: keeps the test's nonces away from the deployer and the nodes.
  const wallet = new ethers.NonceManager(
    new ethers.Wallet(ethers.HDNodeWallet.fromPhrase(DEV_MNEMONIC, undefined, "m/44'/60'/0'/0/9").privateKey, provider),
  );
  const contract = await new ethers.ContractFactory(artifact.abi, artifact.bytecode, wallet).deploy();
  await contract.waitForDeployment();

  const hash = toBytes32(require('crypto').randomBytes(32).toString('hex'));
  await (await contract.anchor(hash, 42)).wait();
  const [exists, height, , submitter] = await contract.getAnchor(hash);
  assert.equal(exists, true);
  assert.equal(Number(height), 42);
  assert.equal(submitter, await wallet.getAddress());

  // A block hash can only be anchored once; the duplicate reverts (at estimation or on-chain).
  await assert.rejects(async () => (await contract.anchor(hash, 42)).wait(), /AlreadyAnchored|revert/i);
  const [missing] = await contract.getAnchor(toBytes32('00'.repeat(31) + '01'));
  assert.equal(missing, false);
});
