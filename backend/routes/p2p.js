// Node-to-node endpoints. These need no user login: every block and
// transaction carries Ed25519 signatures that are verified before use.

const express = require('express');

module.exports = function p2pRoutes({ ledger, network }) {
  const router = express.Router();

  router.get('/info', (req, res) => res.json(network.info()));

  router.post('/handshake', (req, res) => {
    const info = req.body || {};
    const url = typeof info.url === 'string' ? info.url.replace(/\/+$/, '') : null;
    if (url && !network.upsertPeer(url, info)) {
      return res.status(400).json({ success: false, message: 'Invalid node identity.' });
    }
    res.json(network.info());
  });

  router.post('/block', async (req, res) => {
    const { block, from } = req.body || {};
    const sender = typeof from === 'string' ? from.replace(/\/+$/, '') : null;
    if (sender && sender !== network.self && !network.peers.has(sender)) network.handshake(sender).catch(() => {});

    const result = await ledger.receiveBlock(block);
    if (result.status === 'accepted') network.broadcastBlock(block, sender);
    if (result.status === 'needs-sync' && sender) network.syncFrom(sender).catch(() => {});
    if (result.status === 'invalid') console.warn(`[p2p] rejected block from ${sender}: ${result.reason}`);
    res.json(result);
  });

  router.get('/chain', async (req, res) => {
    res.json({ blocks: await ledger.loadChain() });
  });

  return router;
};
