const express = require('express');
const Block = require('../models/block');
const Indicator = require('../models/indicator');
const { expiredQuery, notExpiredQuery, reputationFromCounts, voteWeight } = require('../lib/indicators');

// Same formula the ledger uses to weight votes (lib/indicators.js), so the
// Network page always matches the weights applied to scores.
const reputation = reputationFromCounts;

async function contributions() {
  const [byOrigin, byValidator, votesCast] = await Promise.all([
    Indicator.aggregate([
      { $match: { scope: 'ledger' } },
      {
        $group: {
          _id: '$origin.nodeId',
          name: { $last: '$origin.nodeName' },
          submissions: { $sum: 1 },
          confirmationsReceived: { $sum: '$confirmations' },
          disputesReceived: { $sum: '$disputes' },
          corroborations: { $sum: { $subtract: [{ $size: '$reporters' }, 1] } },
          revoked: { $sum: { $cond: [{ $eq: ['$status', 'revoked'] }, 1, 0] } },
          verified: { $sum: { $cond: [{ $eq: ['$status', 'verified'] }, 1, 0] } },
        },
      },
    ]),
    Block.aggregate([
      { $match: { index: { $gt: 0 } } },
      {
        $group: {
          _id: '$validator.nodeId',
          name: { $last: '$validator.name' },
          blocks: { $sum: 1 },
          transactions: { $sum: { $size: '$transactions' } },
          lastBlockAt: { $max: '$timestamp' },
        },
      },
    ]),
    Indicator.aggregate([{ $match: { scope: 'ledger' } }, { $unwind: '$votes' }, { $group: { _id: '$votes.nodeId', votes: { $sum: 1 } } }]),
  ]);

  const nodes = new Map();
  const blank = (id, name) => ({
    nodeId: id,
    name,
    submissions: 0,
    confirmationsReceived: 0,
    disputesReceived: 0,
    corroborations: 0,
    revoked: 0,
    verified: 0,
    blocks: 0,
    transactions: 0,
    votesCast: 0,
    lastBlockAt: null,
  });
  for (const v of byValidator) nodes.set(v._id, { ...blank(v._id, v.name), ...v, nodeId: v._id });
  for (const o of byOrigin) {
    const n = nodes.get(o._id) || blank(o._id, o.name);
    nodes.set(o._id, { ...n, ...o, nodeId: o._id, name: n.name || o.name });
  }
  for (const v of votesCast) if (nodes.has(v._id)) nodes.get(v._id).votesCast = v.votes;

  return [...nodes.values()]
    .map(({ _id, ...n }) => {
      const rep = reputation(n);
      return { ...n, reputation: rep, voteWeight: voteWeight(rep) };
    })
    .sort((a, b) => b.reputation - a.reputation || b.submissions - a.submissions);
}

module.exports = function networkRoutes({ auth, ledger, network, identity, startedAt }) {
  const router = express.Router();

  // Public: lets the sign-in screen show which node it is talking to.
  router.get('/node', (req, res) => {
    const peers = network.listPeers();
    res.json({
      success: true,
      data: {
        nodeId: identity.nodeId,
        name: identity.name,
        url: network.self,
        height: ledger.height,
        peersOnline: peers.filter((p) => p.status === 'online').length,
      },
    });
  });

  router.get('/network', auth.requireAuth, async (req, res) => {
    res.json({
      success: true,
      data: {
        self: {
          nodeId: identity.nodeId,
          name: identity.name,
          url: network.self,
          publicKey: identity.publicKey,
          height: ledger.height,
          tipHash: ledger.tip.hash,
          pending: ledger.mempool.size,
          uptimeMs: Date.now() - startedAt,
        },
        peers: network.listPeers(),
        lastSync: network.lastSync,
        organisations: await contributions(),
      },
    });
  });

  router.post('/network/peers', auth.requireAuth, async (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ success: false, message: 'Only node admins can add peers.' });
    const url = typeof req.body?.url === 'string' ? req.body.url.trim().replace(/\/+$/, '') : '';
    if (!/^https?:\/\/[^\s]+$/i.test(url)) return res.status(400).json({ success: false, message: 'Enter a valid http(s) URL.' });
    const ok = await network.handshake(url);
    if (!ok) return res.status(502).json({ success: false, message: `Could not reach a ThreatLedger node at ${url}.` });
    network.syncBest().catch(() => {});
    res.json({ success: true, message: `Connected to ${network.peers.get(url)?.name || url}.` });
  });

  router.get('/stats', auth.requireAuth, async (req, res) => {
    const DAY = 24 * 60 * 60 * 1000;
    const days = 14;
    const today = new Date();
    today.setUTCHours(0, 0, 0, 0);
    const since = today.getTime() - (days - 1) * DAY;

    // "Active" here means not revoked and not expired.
    const now = Date.now();
    // Encrypted AMBER records have no public severity/type, so they are left
    // out of the breakdown charts (they still count in the totals).
    const active = { scope: 'ledger', sealed: { $ne: true }, status: { $ne: 'revoked' }, ...notExpiredQuery(now) };
    const [statusCounts, expiredCount, bySeverity, byThreatType, byType, privateCount, recentBlocks, top, orgs] = await Promise.all([
      Indicator.aggregate([
        { $match: { scope: 'ledger', $or: [{ status: 'revoked' }, notExpiredQuery(now)] } },
        { $group: { _id: '$status', count: { $sum: 1 } } },
      ]),
      Indicator.countDocuments({ scope: 'ledger', status: { $ne: 'revoked' }, ...expiredQuery(now) }),
      Indicator.aggregate([{ $match: active }, { $group: { _id: '$severity', count: { $sum: 1 } } }]),
      Indicator.aggregate([{ $match: active }, { $group: { _id: '$threatType', count: { $sum: 1 } } }, { $sort: { count: -1 } }]),
      Indicator.aggregate([{ $match: active }, { $group: { _id: '$type', count: { $sum: 1 } } }, { $sort: { count: -1 } }]),
      Indicator.countDocuments({ scope: 'private' }),
      Block.find({ index: { $gt: 0 }, timestamp: { $gte: since } }, { _id: 0, index: 1, timestamp: 1, transactions: 1 })
        .sort({ index: -1 })
        .lean(),
      Indicator.find(active, { _id: 0, key: 1, value: 1, type: 1, severity: 1, score: 1, status: 1, threatType: 1, reporters: 1 })
        .sort({ score: -1, lastSeen: -1 })
        .limit(6)
        .lean(),
      contributions(),
    ]);

    const statuses = Object.fromEntries(statusCounts.map((s) => [s._id, s.count]));
    const timeline = Array.from({ length: days }, (_, i) => ({ day: new Date(since + i * DAY).toISOString().slice(0, 10), submissions: 0, votes: 0 }));
    const recent = [];
    let txTotal = 0;
    for (const b of recentBlocks) {
      for (const tx of b.transactions) {
        txTotal++;
        const slot = timeline[Math.floor((tx.timestamp - since) / DAY)];
        if (slot) {
          if (tx.type === 'INDICATOR_SUBMIT' || tx.type === 'INDICATOR_SUBMIT_SEALED') slot.submissions++;
          else slot.votes++;
        }
        if (recent.length < 12) {
          recent.push({
            txId: tx.id,
            type: tx.type,
            nodeName: tx.origin.nodeName,
            author: tx.author?.name,
            timestamp: tx.timestamp,
            blockIndex: b.index,
            value: tx.type === 'INDICATOR_SUBMIT_SEALED' ? `encrypted for ${(tx.payload.recipients?.length || 1) - 1} org(s)` : tx.payload.value,
            indicatorType: tx.payload.type,
            severity: tx.payload.severity,
            key: tx.payload.key || tx.payload.ref,
            verdict: tx.payload.verdict,
          });
        }
      }
    }
    recent.sort((a, b) => b.timestamp - a.timestamp);

    const peers = network.listPeers();
    res.json({
      success: true,
      data: {
        totals: {
          indicators: Object.entries(statuses).reduce((s, [k, v]) => (k === 'revoked' ? s : s + v), 0),
          verified: statuses.verified || 0,
          disputed: statuses.disputed || 0,
          revoked: statuses.revoked || 0,
          expired: expiredCount,
          private: privateCount,
          critical: bySeverity.find((s) => s._id === 'Critical')?.count || 0,
          blocks: ledger.height,
          pending: ledger.mempool.size,
          organisations: orgs.length,
          peersOnline: peers.filter((p) => p.status === 'online').length,
          peersTotal: peers.length,
          transactions14d: txTotal,
        },
        bySeverity: ['Critical', 'High', 'Medium', 'Low'].map((s) => ({ key: s, count: bySeverity.find((x) => x._id === s)?.count || 0 })),
        byThreatType: byThreatType.map((t) => ({ key: t._id, count: t.count })),
        byType: byType.map((t) => ({ key: t._id, count: t.count })),
        timeline,
        recent,
        top: top.map(({ reporters, ...t }) => ({ ...t, reporters: reporters.length })),
        organisations: orgs.slice(0, 6),
      },
    });
  });

  return router;
};
