// Public anchoring: periodically writes a recent ledger block hash into the
// ThreatLedgerAnchor smart contract on an EVM chain, and mirrors every node's
// Anchored events locally. Because the contract is append-only and public,
// rewriting consortium history after anchoring is detectable by anyone, even
// if every consortium node colluded.

const { ethers } = require('ethers');
const Anchor = require('../models/anchor');
const Block = require('../models/block');
const artifact = require('../lib/anchor-artifact.json');
const { LOCAL_CHAIN_ID, DEV_MNEMONIC, toBytes32, fromBytes32, pickAnchorTarget, coveringAnchor, checkIntegrity, matchingAnchors } = require('../lib/anchoring');

const MAX_LOG_RANGE = 5000;
const PROJECTION = { _id: 0 };

function disabledService() {
  return {
    enabled: false,
    start: async () => {},
    stop: () => {},
    status: () => ({ enabled: false, reason: 'Set ANCHOR_RPC_URL to anchor ledger blocks to a public chain.' }),
    account: () => ({ account: null }),
    submitterName: () => null,
    proofFor: async () => null,
    integrity: async () => ({ status: 'disabled', checked: 0, matched: 0, ahead: 0, mismatches: [] }),
    verifyOnChain: async () => {
      throw Object.assign(new Error('Anchoring is disabled on this node.'), { status: 400 });
    },
    anchorNow: async () => {
      throw Object.assign(new Error('Anchoring is disabled on this node.'), { status: 400 });
    },
  };
}

async function rpcChainId(url) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
    signal: AbortSignal.timeout(4000),
  });
  const json = await res.json();
  if (!json.result) throw new Error(json.error?.message || 'eth_chainId failed');
  return Number(BigInt(json.result));
}

function createAnchorService({ config, ledger, identity }) {
  const cfg = config.anchor || {};
  if (!cfg.rpcUrl) return disabledService();

  const state = {
    connected: false,
    chainId: null,
    account: null,
    balance: null,
    lastError: null,
    lastErrorAt: null,
    lastTickAt: null,
    scannedTo: cfg.startBlock - 1,
  };
  let provider = null;
  let wallet = null;
  let contract = null;
  let timer = null;
  let running = false;

  function setError(message) {
    if (state.lastError !== message) console.warn(`[anchor] ${message}`);
    state.lastError = message;
    state.lastErrorAt = Date.now();
  }

  function clearError() {
    if (state.lastError) console.log('[anchor] recovered');
    state.lastError = null;
    state.lastErrorAt = null;
  }

  async function connect() {
    // Detect the chain ourselves so ethers does not spam retries while the RPC is down.
    const chainId = await rpcChainId(cfg.rpcUrl);
    provider = new ethers.JsonRpcProvider(cfg.rpcUrl, chainId, { staticNetwork: ethers.Network.from(chainId) });

    let key = cfg.privateKey;
    if (!key) {
      if (chainId !== LOCAL_CHAIN_ID) throw new Error(`ANCHOR_PRIVATE_KEY is required on chain ${chainId}.`);
      const index = Math.min(Math.max(Math.trunc(cfg.devAccount) || 1, 1), 9);
      key = ethers.HDNodeWallet.fromPhrase(DEV_MNEMONIC, undefined, `m/44'/60'/0'/0/${index}`).privateKey;
    }
    wallet = new ethers.Wallet(key, provider);
    if ((await provider.getCode(cfg.contract)) === '0x') {
      throw new Error(`No ThreatLedgerAnchor contract at ${cfg.contract} on chain ${chainId}. Run "npm run chain:deploy".`);
    }
    contract = new ethers.Contract(cfg.contract, artifact.abi, wallet);
    state.chainId = chainId;
    state.account = wallet.address;
    state.connected = true;
    console.log(`[anchor] anchoring to ${cfg.contract} on chain ${chainId} as ${wallet.address}`);
    await reconcile();
  }

  // The local mirror must never claim more than the contract holds (e.g. after
  // a dev chain was reset). Drop mirrored anchors the contract doesn't have;
  // the next tick re-anchors the current tip.
  async function reconcile() {
    const mirrored = await Anchor.find({ status: { $in: ['confirmed', 'pending'] } }, { blockHash: 1, height: 1 }).lean();
    let dropped = 0;
    for (const a of mirrored) {
      const [exists] = await contract.getAnchor(toBytes32(a.blockHash));
      if (!exists) {
        await Anchor.deleteOne({ blockHash: a.blockHash });
        dropped++;
      }
    }
    if (dropped) console.warn(`[anchor] dropped ${dropped} mirrored anchors that are not on chain ${state.chainId} (chain was reset?)`);
    state.scannedTo = cfg.startBlock - 1;
  }

  // Mirror Anchored events from every node into the local Anchor collection.
  async function scanEvents() {
    const head = await provider.getBlockNumber();
    // A reset dev chain restarts from block 0: reconcile and rescan.
    if (head < state.scannedTo) await reconcile();
    if (head <= state.scannedTo) return;
    const blockTimes = new Map();
    while (state.scannedTo < head) {
      const from = state.scannedTo + 1;
      const to = Math.min(head, from + MAX_LOG_RANGE - 1);
      const events = await contract.queryFilter(contract.filters.Anchored(), from, to);
      for (const ev of events) {
        const [submitter, height, b32] = ev.args;
        if (!blockTimes.has(ev.blockNumber)) blockTimes.set(ev.blockNumber, (await ev.getBlock()).timestamp * 1000);
        await Anchor.updateOne(
          { blockHash: fromBytes32(b32) },
          {
            $set: {
              height: Number(height),
              status: 'confirmed',
              txHash: ev.transactionHash,
              blockNumber: ev.blockNumber,
              submitter,
              own: submitter.toLowerCase() === state.account.toLowerCase(),
              chainId: state.chainId,
              contract: cfg.contract,
              anchoredAt: blockTimes.get(ev.blockNumber),
              error: null,
            },
          },
          { upsert: true },
        );
      }
      state.scannedTo = to;
    }
  }

  const trusted = new Set((cfg.trustedSubmitters || []).map((a) => a.toLowerCase()));
  // Anchoring accounts of consortium peers, learned from GET /api/anchors/account.
  const peerAccounts = new Map();
  let peerRefreshAt = 0;
  const isTrusted = (a) => {
    const s = String(a.submitter).toLowerCase();
    return a.own || trusted.has(s) || peerAccounts.has(s);
  };

  async function refreshPeerAccounts() {
    const peers = ledger.network ? ledger.network.listPeers().filter((p) => p.status === 'online') : [];
    const known = new Set([...peerAccounts.values()].map((v) => v.nodeId));
    // Refresh at most once a minute, unless an online peer is still unknown.
    if (peers.every((p) => known.has(p.nodeId)) && Date.now() - peerRefreshAt < 60000) return;
    peerRefreshAt = Date.now();
    await Promise.all(
      peers.map(async (p) => {
        try {
          const res = await fetch(`${p.url}/api/anchors/account`, { signal: AbortSignal.timeout(3000) });
          const info = await res.json();
          // Only accept peers anchoring to the same contract on the same chain.
          if (info.account && info.chainId === state.chainId && String(info.contract).toLowerCase() === cfg.contract.toLowerCase()) {
            peerAccounts.set(info.account.toLowerCase(), { nodeId: info.nodeId, name: info.name || p.name });
          }
        } catch {
          /* peer offline or anchoring disabled */
        }
      }),
    );
  }

  function submitterName(address) {
    if (!address) return null;
    if (state.account && address.toLowerCase() === state.account.toLowerCase()) return identity?.name || 'This node';
    return peerAccounts.get(address.toLowerCase())?.name || null;
  }

  // Confirmed anchors plus this node's block hash at each anchored height.
  async function snapshot() {
    const anchors = await Anchor.find({ status: 'confirmed' }, PROJECTION).lean();
    const heights = [...new Set(anchors.map((a) => a.height))];
    const blocks = await Block.find({ index: { $in: heights } }, { index: 1, hash: 1 }).lean();
    return { anchors, local: new Map(blocks.map((b) => [b.index, b.hash])) };
  }

  async function latestMatching() {
    const { anchors, local } = await snapshot();
    return matchingAnchors(anchors, local).reduce((best, a) => (!best || a.height > best.height ? a : best), null);
  }

  async function latestConfirmedHeight() {
    const latest = await latestMatching();
    return latest ? latest.height : null;
  }

  async function anchorBlock(height) {
    const block = await Block.findOne({ index: height }, { hash: 1, index: 1 }).lean();
    if (!block) return null;
    const b32 = toBytes32(block.hash);
    // Another node may already have anchored this exact block.
    const [exists] = await contract.getAnchor(b32);
    if (exists) return null;

    let tx;
    try {
      tx = await contract.anchor(b32, height);
    } catch (err) {
      if (/AlreadyAnchored/.test(err.shortMessage || err.message || '')) return null;
      throw err;
    }
    await Anchor.updateOne(
      { blockHash: block.hash },
      {
        $setOnInsert: { blockHash: block.hash },
        $set: { height, status: 'pending', txHash: tx.hash, submitter: wallet.address, own: true, chainId: state.chainId, contract: cfg.contract, anchoredAt: Date.now() },
      },
      { upsert: true },
    );
    let receipt;
    try {
      receipt = await tx.wait(1, 60000);
    } catch (err) {
      // Lost a race: another node anchored the same block first. Its event
      // will be mirrored by the next scan, so drop our pending record.
      const [existsNow] = await contract.getAnchor(b32);
      if (existsNow) {
        await Anchor.deleteOne({ blockHash: block.hash, status: 'pending', own: true });
        return null;
      }
      await Anchor.updateOne({ blockHash: block.hash }, { $set: { status: 'failed', error: err.shortMessage || err.message } });
      throw err;
    }
    await Anchor.updateOne(
      { blockHash: block.hash },
      { $set: { status: receipt.status === 1 ? 'confirmed' : 'failed', blockNumber: receipt.blockNumber, error: receipt.status === 1 ? null : 'reverted' } },
    );
    console.log(`[anchor] anchored block #${height} (${block.hash.slice(0, 12)}) in tx ${tx.hash.slice(0, 12)}`);
    return receipt;
  }

  async function tick({ force = false } = {}) {
    if (running) return null;
    running = true;
    state.lastTickAt = Date.now();
    try {
      if (!state.connected) await connect();
      await scanEvents();
      await refreshPeerAccounts();
      const height = pickAnchorTarget(ledger.height, force ? 0 : cfg.depth, await latestConfirmedHeight());
      const receipt = height ? await anchorBlock(height) : null;
      if (receipt) await scanEvents();
      state.balance = ethers.formatEther(await provider.getBalance(wallet.address));
      clearError();
      return receipt;
    } catch (err) {
      const msg = err.shortMessage || err.message || String(err);
      if (/ECONNREFUSED|fetch failed|timeout|aborted/i.test(msg)) {
        state.connected = false;
        setError(`Chain RPC unreachable at ${cfg.rpcUrl}; will retry.`);
      } else {
        if (/No ThreatLedgerAnchor contract|required on chain/.test(msg)) state.connected = false;
        setError(msg);
      }
      return null;
    } finally {
      running = false;
    }
  }

  // Whose anchors may raise an alarm: ours, allow-listed accounts, and any
  // submitter that has anchored at least one block matching this chain (which
  // only consortium members can know). Outsiders' junk anchors never match,
  // so they are ignored rather than triggering false alarms.
  async function integrity() {
    const { anchors, local } = await snapshot();
    const corroborated = new Set(matchingAnchors(anchors, local).map((a) => String(a.submitter).toLowerCase()));
    return checkIntegrity(anchors, local, ledger.height, (a) => isTrusted(a) || corroborated.has(String(a.submitter).toLowerCase()));
  }

  return {
    enabled: true,
    async start() {
      await tick();
      timer = setInterval(() => tick(), cfg.intervalMs);
    },
    stop() {
      clearInterval(timer);
    },
    submitterName,
    account() {
      return {
        nodeId: identity?.nodeId,
        name: identity?.name,
        account: state.account,
        chainId: state.chainId,
        contract: cfg.contract,
      };
    },
    status() {
      return {
        knownPeerAccounts: peerAccounts.size,
        enabled: true,
        connected: state.connected,
        rpcUrl: cfg.rpcUrl,
        chainId: state.chainId,
        localChain: state.chainId === LOCAL_CHAIN_ID,
        contract: cfg.contract,
        account: state.account,
        balance: state.balance,
        intervalMs: cfg.intervalMs,
        depth: cfg.depth,
        explorerUrl: cfg.explorerUrl,
        lastError: state.lastError,
        lastErrorAt: state.lastErrorAt,
        lastTickAt: state.lastTickAt,
        scannedTo: state.scannedTo,
      };
    },
    latestMatching,
    async proofFor(index) {
      const { anchors, local: hashes } = await snapshot();
      const anchor = coveringAnchor(matchingAnchors(anchors, hashes), index);
      if (!anchor) return null;
      const local = { hash: hashes.get(anchor.height) };
      return {
        height: anchor.height,
        blockHash: anchor.blockHash,
        txHash: anchor.txHash,
        blockNumber: anchor.blockNumber,
        submitter: anchor.submitter,
        own: anchor.own,
        chainId: anchor.chainId,
        contract: anchor.contract,
        anchoredAt: anchor.anchoredAt,
        matchesLocal: local?.hash === anchor.blockHash,
        submitterName: submitterName(anchor.submitter),
      };
    },
    integrity,
    // Live read from the contract, bypassing our local mirror entirely.
    async verifyOnChain(blockHash) {
      if (!state.connected) await connect();
      const [exists, height, timestamp, submitter] = await contract.getAnchor(toBytes32(blockHash));
      const onChain = exists ? { exists: true, height: Number(height), timestamp: Number(timestamp) * 1000, submitter } : { exists: false };
      const local = exists ? await Block.findOne({ index: Number(height) }, { index: 1, hash: 1, _id: 0 }).lean() : null;
      return {
        blockHash,
        chainId: state.chainId,
        contract: cfg.contract,
        onChain,
        local: local ? { index: local.index, hash: local.hash } : null,
        match: Boolean(exists && local && local.hash === blockHash),
      };
    },
    async anchorNow() {
      const receipt = await tick({ force: true });
      if (state.lastError) throw Object.assign(new Error(state.lastError), { status: 502 });
      return receipt ? { anchored: true, txHash: receipt.hash, blockNumber: receipt.blockNumber } : { anchored: false };
    },
  };
}

module.exports = { createAnchorService };
