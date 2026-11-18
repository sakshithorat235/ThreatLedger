require('dotenv').config({ quiet: true });
const path = require('path');

const port = Number(process.env.PORT) || 5001;
const trimSlash = (s) => s.trim().replace(/\/+$/, '');

module.exports = {
  port,
  // Human-readable organisation name shown to other nodes.
  nodeName: process.env.NODE_NAME || `ThreatLedger Node ${port}`,
  // Public URL other nodes use to reach this node.
  nodeUrl: trimSlash(process.env.NODE_URL || `http://localhost:${port}`),
  mongoUri: process.env.MONGODB_URI || `mongodb://127.0.0.1:27027/threatledger_${port}`,
  // Bootstrap peers; more are discovered automatically via peer exchange.
  peers: (process.env.PEERS || '').split(',').map(trimSlash).filter(Boolean),
  dataDir: process.env.DATA_DIR || path.join(__dirname, 'data'),
  jwtSecret: process.env.JWT_SECRET || null,
  blockIntervalMs: Number(process.env.BLOCK_INTERVAL_MS) || 3000,
  heartbeatIntervalMs: Number(process.env.HEARTBEAT_INTERVAL_MS) || 8000,
  corsOrigin: process.env.CORS_ORIGIN || '*',
};
