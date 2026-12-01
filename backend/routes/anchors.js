const express = require('express');
const Anchor = require('../models/anchor');
const Block = require('../models/block');

module.exports = function anchorsRoutes({ auth, anchor, ledger }) {
  const router = express.Router();

  // Public: lets consortium peers learn which account this node anchors with,
  // so its anchors can raise integrity alarms on their side.
  router.get('/account', (req, res) => res.json(anchor.account()));

  router.use(auth.requireAuth);

  // Status, recent anchors (from every node) and the integrity check.
  router.get('/', async (req, res) => {
    const status = anchor.status();
    if (!anchor.enabled) {
      return res.json({ success: true, data: { status, anchors: [], total: 0, page: 1, pages: 1, latest: null, integrity: await anchor.integrity() } });
    }
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const [anchors, total, latest, integrity] = await Promise.all([
      Anchor.find({}, { _id: 0 }).sort({ height: -1 }).skip((page - 1) * limit).limit(limit).lean(),
      Anchor.countDocuments(),
      anchor.latestMatching(),
      anchor.integrity(),
    ]);
    // Flag anchors that don't match this chain (another network, or junk:
    // the contract is permissionless).
    const blocks = await Block.find({ index: { $in: anchors.map((a) => a.height) } }, { index: 1, hash: 1 }).lean();
    const local = new Map(blocks.map((b) => [b.index, b.hash]));
    for (const a of anchors) {
      a.matchesLocal = local.get(a.height) === a.blockHash;
      a.submitterName = anchor.submitterName(a.submitter);
    }
    res.json({
      success: true,
      data: {
        status,
        anchors,
        total,
        page,
        pages: Math.max(Math.ceil(total / limit), 1),
        latest,
        ledgerHeight: ledger.height,
        integrity,
      },
    });
  });

  // Which public anchor commits to this ledger block (if any).
  router.get('/block/:index', async (req, res) => {
    const index = Number(req.params.index);
    if (!Number.isInteger(index) || index < 0) return res.status(400).json({ success: false, message: 'Invalid block index.' });
    res.json({ success: true, data: { enabled: anchor.enabled, anchor: anchor.enabled ? await anchor.proofFor(index) : null, status: anchor.status() } });
  });

  // Read the contract live and compare with this node's chain.
  router.get('/verify/:blockHash', async (req, res) => {
    if (!/^[0-9a-f]{64}$/i.test(req.params.blockHash)) {
      return res.status(400).json({ success: false, message: 'Block hash must be 64 hex characters.' });
    }
    try {
      res.json({ success: true, data: await anchor.verifyOnChain(req.params.blockHash.toLowerCase()) });
    } catch (err) {
      res.status(err.status || 502).json({ success: false, message: err.shortMessage || err.message });
    }
  });

  // Admin: anchor the current tip immediately (handy for demos).
  router.post('/now', async (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ success: false, message: 'Only node admins can trigger anchoring.' });
    try {
      const result = await anchor.anchorNow();
      res.json({ success: true, message: result.anchored ? 'Ledger tip anchored on-chain.' : 'Tip is already anchored.', data: result });
    } catch (err) {
      res.status(err.status || 502).json({ success: false, message: err.message });
    }
  });

  return router;
};
