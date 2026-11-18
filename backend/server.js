// ==========================================
// THREATLEDGER NODE
// One organisation's node in the decentralised threat-intelligence network.
// ==========================================

const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');

const config = require('./config');
const events = require('./services/events');
const { loadIdentity } = require('./services/identity');
const { Ledger } = require('./services/ledger');
const { Network } = require('./services/network');
const { createAuth } = require('./middleware/auth');

function createApp({ ledger, network, identity, auth, startedAt }) {
  const app = express();
  app.disable('x-powered-by');
  app.use(cors({ origin: config.corsOrigin === '*' ? true : config.corsOrigin.split(',') }));
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (req, res) => {
    res.json({
      success: true,
      node: identity.name,
      database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
      height: ledger.height,
    });
  });

  const deps = { ledger, network, identity, auth, startedAt };
  app.use('/api/auth', require('./routes/auth')(deps));
  app.use('/api/indicators', require('./routes/indicators')(deps));
  app.use('/api/ledger', require('./routes/ledger')(deps));
  app.use('/api/p2p', require('./routes/p2p')(deps));
  app.use('/api', require('./routes/network')(deps));

  // Live updates for the dashboard (Server-Sent Events).
  app.get('/api/events', auth.requireAuth, (req, res) => {
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.flushHeaders();
    const send = (event) => (data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    const handlers = Object.fromEntries(['block', 'chain', 'peer', 'mempool'].map((e) => [e, send(e)]));
    for (const [e, h] of Object.entries(handlers)) events.on(e, h);
    send('hello')({ height: ledger.height, node: identity.name });
    const ping = setInterval(() => res.write(': ping\n\n'), 20000);
    req.on('close', () => {
      clearInterval(ping);
      for (const [e, h] of Object.entries(handlers)) events.off(e, h);
    });
  });

  app.use('/api', (req, res) => res.status(404).json({ success: false, message: 'Not found.' }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ success: false, message: 'Request body is not valid JSON.' });
    }
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ success: false, message: 'Request body is too large.' });
    }
    console.error('[api] unhandled error:', err);
    return res.status(500).json({ success: false, message: 'Something went wrong on this node.' });
  });

  return app;
}

async function main() {
  const startedAt = Date.now();
  const identity = loadIdentity(config);
  const auth = createAuth(config.jwtSecret || identity.derivedSecret);

  await mongoose.connect(config.mongoUri);
  console.log(`[db] connected to ${config.mongoUri.replace(/\/\/[^@]*@/, '//***@')}`);

  const ledger = new Ledger({ identity, blockIntervalMs: config.blockIntervalMs });
  await ledger.init();
  const network = new Network({ config, identity, ledger });
  ledger.attachNetwork(network);

  const app = createApp({ ledger, network, identity, auth, startedAt });
  const server = app.listen(config.port, () => {
    console.log(`[node] ${identity.name} (${identity.nodeId}) listening on ${config.nodeUrl}`);
  });

  ledger.start();
  network.start().catch((err) => console.error('[network] start failed:', err.message));

  const shutdown = async () => {
    ledger.stop();
    network.stop();
    await ledger.seal().catch(() => {});
    server.close();
    await mongoose.disconnect();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[node] startup failed:', err.message);
    process.exit(1);
  });
}

module.exports = { createApp };
