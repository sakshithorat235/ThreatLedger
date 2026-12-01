// Ledger service: owns this node's copy of the chain, the mempool of
// not-yet-sealed transactions, and the materialised indicator state.

const Block = require('../models/block');
const Indicator = require('../models/indicator');
const events = require('./events');
const {
  GENESIS,
  createTx,
  createBlock,
  verifyBlock,
  validateChain,
  isBetterChain,
  stripBlock,
} = require('../lib/chain');
const { applyTransaction, replayChain, indicatorKey, reweigh } = require('../lib/indicators');

// Serialises every chain mutation so appends, seals and fork switches can
// never interleave.
class Mutex {
  constructor() {
    this.tail = Promise.resolve();
  }
  run(fn) {
    const result = this.tail.then(() => fn());
    this.tail = result.catch(() => {});
    return result;
  }
}

function txKey(tx) {
  if (tx.type === 'INDICATOR_SUBMIT') return indicatorKey(tx.payload.type, tx.payload.value);
  return typeof tx.payload?.key === 'string' ? tx.payload.key : null;
}

function blockSummary(block) {
  return {
    index: block.index,
    hash: block.hash,
    timestamp: block.timestamp,
    validator: block.validator ? { nodeId: block.validator.nodeId, name: block.validator.name } : null,
    txCount: block.transactions.length,
  };
}

class Ledger {
  constructor({ identity, blockIntervalMs }) {
    this.identity = identity;
    this.blockIntervalMs = blockIntervalMs;
    this.mempool = new Map();
    this.lock = new Mutex();
    this.tip = null;
    this.network = null;
  }

  attachNetwork(network) {
    this.network = network;
  }

  async init() {
    if (!(await Block.exists({ index: 0 }))) {
      await Block.create({ ...GENESIS });
    }
    let blocks = await this.loadChain();
    const check = validateChain(blocks);
    if (!check.valid) {
      if (check.at === 0) {
        throw new Error('Stored genesis block does not match this software version. Use a fresh database.');
      }
      console.warn(`[ledger] stored chain invalid at block ${check.at} (${check.reason}); truncating`);
      await Block.deleteMany({ index: { $gte: check.at } });
      blocks = blocks.slice(0, check.at);
    }
    this.tip = blocks[blocks.length - 1];
    await this.rebuildState(blocks);
    console.log(`[ledger] chain loaded: height ${this.tip.index}, tip ${this.tip.hash.slice(0, 12)}`);
  }

  start() {
    this.sealTimer = setInterval(() => {
      this.seal().catch((err) => console.error('[ledger] seal failed:', err.message));
    }, this.blockIntervalMs);
  }

  stop() {
    clearInterval(this.sealTimer);
  }

  get height() {
    return this.tip ? this.tip.index : 0;
  }

  summary() {
    return { height: this.height, tipHash: this.tip?.hash, pending: this.mempool.size };
  }

  async loadChain(fromIndex = 0) {
    const docs = await Block.find({ index: { $gte: fromIndex } }).sort({ index: 1 }).lean();
    return docs.map(stripBlock);
  }

  // Create, sign and queue a transaction. It becomes part of the ledger the
  // next time this node seals a block.
  submit({ type, payload, author }) {
    const tx = createTx({ type, payload, author }, this.identity);
    this.mempool.set(tx.id, tx);
    events.emit('mempool', { pending: this.mempool.size, txId: tx.id, type });
    return tx;
  }

  pending() {
    return [...this.mempool.values()];
  }

  async seal() {
    const block = await this.lock.run(async () => {
      if (!this.mempool.size) return null;
      const candidates = [...this.mempool.values()];
      const ids = candidates.map((t) => t.id);
      const already = await Block.find({ 'transactions.id': { $in: ids } }, { 'transactions.id': 1 }).lean();
      const onChain = new Set(already.flatMap((b) => b.transactions.map((t) => t.id)));
      for (const id of onChain) this.mempool.delete(id);

      const fresh = candidates.filter((t) => !onChain.has(t.id));
      if (!fresh.length) return null;

      const next = createBlock(this.tip, fresh, this.identity);
      await Block.create(next);
      await this.applyBlock(next);
      this.tip = next;
      for (const t of fresh) this.mempool.delete(t.id);
      events.emit('block', { ...blockSummary(next), source: 'local' });
      return next;
    });
    if (block && this.network) this.network.broadcastBlock(block);
    return block;
  }

  // Handle a block gossiped by a peer.
  async receiveBlock(block) {
    return this.lock.run(async () => {
      if (!block || typeof block.hash !== 'string' || typeof block.index !== 'number') {
        return { status: 'invalid', reason: 'malformed block' };
      }
      if (await Block.exists({ hash: block.hash })) return { status: 'known' };

      if (block.index === this.tip.index + 1 && block.prevHash === this.tip.hash) {
        const res = verifyBlock(block, this.tip);
        if (!res.valid) return { status: 'invalid', reason: res.reason };
        const ids = block.transactions.map((t) => t.id);
        if (await Block.exists({ 'transactions.id': { $in: ids } })) {
          return { status: 'invalid', reason: 'block replays a transaction already on chain' };
        }
        const clean = stripBlock(block);
        await Block.create(clean);
        await this.applyBlock(clean);
        this.tip = clean;
        events.emit('block', { ...blockSummary(clean), source: 'peer' });
        return { status: 'accepted' };
      }

      const candidate = { height: block.index, tipHash: block.hash };
      if (isBetterChain(candidate, { height: this.tip.index, tipHash: this.tip.hash })) {
        return { status: 'needs-sync' };
      }
      return { status: 'stale' };
    });
  }

  // Consider adopting a full chain fetched from a peer.
  async considerChain(blocks, source) {
    return this.lock.run(async () => {
      if (!Array.isArray(blocks) || !blocks.length) return { replaced: false, reason: 'empty chain' };
      const candidate = { height: blocks.length - 1, tipHash: blocks[blocks.length - 1].hash };
      if (!isBetterChain(candidate, { height: this.tip.index, tipHash: this.tip.hash })) {
        return { replaced: false, reason: 'our chain is already preferred' };
      }
      const clean = blocks.map(stripBlock);
      const check = validateChain(clean);
      if (!check.valid) {
        console.warn(`[ledger] rejected chain from ${source}: ${check.reason}`);
        return { replaced: false, reason: check.reason };
      }
      const result = await this.replaceChain(clean);
      console.log(
        `[ledger] adopted chain from ${source}: height ${candidate.height}, fork at ${result.forkIndex}, re-queued ${result.requeued}`,
      );
      return { replaced: true, ...result };
    });
  }

  async replaceChain(newBlocks) {
    const ours = await this.loadChain();
    let fork = 1;
    while (fork < ours.length && fork < newBlocks.length && ours[fork].hash === newBlocks[fork].hash) fork++;

    const orphaned = ours.slice(fork);
    await Block.deleteMany({ index: { $gte: fork } });
    if (newBlocks.length > fork) await Block.insertMany(newBlocks.slice(fork), { ordered: true });

    // Our own transactions from abandoned blocks go back into the mempool so
    // they are re-sealed on top of the winning chain. Nothing is lost.
    const adopted = new Set(newBlocks.flatMap((b) => b.transactions.map((t) => t.id)));
    let requeued = 0;
    for (const b of orphaned) {
      for (const tx of b.transactions) {
        if (tx.origin.nodeId === this.identity.nodeId && !adopted.has(tx.id)) {
          this.mempool.set(tx.id, tx);
          requeued++;
        }
      }
    }
    for (const id of [...this.mempool.keys()]) if (adopted.has(id)) this.mempool.delete(id);

    this.tip = newBlocks[newBlocks.length - 1];
    await this.rebuildState(newBlocks);
    events.emit('chain', { height: this.tip.index, tipHash: this.tip.hash, forkIndex: fork, orphaned: orphaned.length });
    return { forkIndex: fork, orphaned: orphaned.length, requeued };
  }

  async applyBlock(block) {
    for (const tx of block.transactions) {
      const key = txKey(tx);
      if (!key) continue;
      const existing = await Indicator.findOne({ key, scope: 'ledger' }, { _id: 0 }).lean();
      const next = applyTransaction(existing, tx, block.index);
      if (next) await Indicator.replaceOne({ key, scope: 'ledger' }, next, { upsert: true });
    }
    await this.reweighState();
  }

  // Reputations change as blocks arrive, so vote weights (and therefore
  // scores and statuses) are refreshed across all shared indicators. The
  // result depends only on the chain, so it is the same on every node.
  async reweighState() {
    const all = await Indicator.find({ scope: 'ledger' }, { _id: 0 }).lean();
    const { changed } = reweigh(all);
    if (!changed.length) return;
    await Indicator.bulkWrite(
      changed.map((ind) => ({
        updateOne: {
          filter: { key: ind.key, scope: 'ledger' },
          update: {
            $set: {
              score: ind.score,
              status: ind.status,
              votes: ind.votes,
              weightedConfirmations: ind.weightedConfirmations,
              weightedDisputes: ind.weightedDisputes,
            },
          },
        },
      })),
    );
  }

  async rebuildState(blocks) {
    const state = replayChain(blocks);
    await Indicator.deleteMany({ scope: 'ledger' });
    if (state.size) await Indicator.insertMany([...state.values()], { ordered: false });
  }

  // Full independent re-verification of every hash, link and signature.
  async verify() {
    const started = Date.now();
    const blocks = await this.loadChain();
    const res = validateChain(blocks);
    return { ...res, height: blocks.length - 1, durationMs: Date.now() - started };
  }
}

module.exports = { Ledger, blockSummary };
