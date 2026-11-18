const express = require('express');
const Block = require('../models/block');
const { verifyTx, hashBlock, merkleRoot, stripBlock } = require('../lib/chain');
const { verify } = require('../lib/crypto');

function inspectBlock(block) {
  const hashValid = hashBlock(block) === block.hash;
  const merkleValid = merkleRoot(block.transactions.map((t) => t.id)) === block.merkleRoot;
  const signatureValid = block.index === 0 ? true : verify(block.hash, block.signature, block.validator?.publicKey);
  return { hashValid, merkleValid, signatureValid };
}

function txView(tx) {
  return { ...tx, origin: { nodeId: tx.origin.nodeId, nodeName: tx.origin.nodeName }, signatureValid: verifyTx(tx).valid };
}

module.exports = function ledgerRoutes({ auth, ledger }) {
  const router = express.Router();
  router.use(auth.requireAuth);

  router.get('/blocks', async (req, res) => {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const docs = await Block.aggregate([
      { $sort: { index: -1 } },
      { $skip: (page - 1) * limit },
      { $limit: limit },
      {
        $project: {
          _id: 0,
          index: 1,
          hash: 1,
          prevHash: 1,
          timestamp: 1,
          merkleRoot: 1,
          validator: { nodeId: '$validator.nodeId', name: '$validator.name' },
          txCount: { $size: '$transactions' },
          txTypes: '$transactions.type',
        },
      },
    ]);
    const total = ledger.height + 1;
    res.json({ success: true, data: docs, total, page, pages: Math.max(Math.ceil(total / limit), 1) });
  });

  router.get('/blocks/:index', async (req, res) => {
    const index = Number(req.params.index);
    const doc = await Block.findOne(Number.isInteger(index) ? { index } : { hash: req.params.index }).lean();
    if (!doc) return res.status(404).json({ success: false, message: 'Block not found.' });
    const block = stripBlock(doc);
    res.json({
      success: true,
      data: {
        ...block,
        validator: block.validator ? { nodeId: block.validator.nodeId, name: block.validator.name } : null,
        transactions: block.transactions.map(txView),
      },
      checks: inspectBlock(block),
      isTip: block.index === ledger.height,
    });
  });

  router.get('/tx/:id', async (req, res) => {
    const doc = await Block.findOne({ 'transactions.id': req.params.id }, { _id: 0 }).lean();
    if (!doc) {
      const pending = ledger.pending().find((t) => t.id === req.params.id);
      if (pending) return res.json({ success: true, data: txView(pending), block: null, pending: true });
      return res.status(404).json({ success: false, message: 'Transaction not found.' });
    }
    const tx = doc.transactions.find((t) => t.id === req.params.id);
    res.json({
      success: true,
      data: txView(tx),
      block: { index: doc.index, hash: doc.hash, timestamp: doc.timestamp, confirmations: ledger.height - doc.index + 1 },
      pending: false,
    });
  });

  router.get('/pending', (req, res) => {
    res.json({ success: true, data: ledger.pending().map(txView) });
  });

  router.get('/verify', async (req, res) => {
    res.json({ success: true, data: await ledger.verify() });
  });

  return router;
};
