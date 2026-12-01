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

  // Public anchoring to an EVM chain (optional; disabled unless ANCHOR_RPC_URL is set).
  anchor: {
    rpcUrl: process.env.ANCHOR_RPC_URL ? trimSlash(process.env.ANCHOR_RPC_URL) : null,
    // Default = deterministic address of the first deployment on a fresh local chain.
    contract: process.env.ANCHOR_CONTRACT || '0x5FbDB2315678afecb367f032d93F642f64180aa3',
    // Required on real chains. On local dev chains (chainId 31337) a well-known
    // dev account is used instead, picked by ANCHOR_DEV_ACCOUNT (1-9).
    privateKey: process.env.ANCHOR_PRIVATE_KEY || null,
    devAccount: Number(process.env.ANCHOR_DEV_ACCOUNT) || ((port - 1) % 8) + 1,
    intervalMs: Number(process.env.ANCHOR_INTERVAL_MS) || 20000,
    // Anchor the block this many blocks behind the tip, so blocks that may still
    // be replaced by fork resolution are not anchored.
    depth: process.env.ANCHOR_DEPTH !== undefined ? Number(process.env.ANCHOR_DEPTH) : 1,
    startBlock: Number(process.env.ANCHOR_START_BLOCK) || 0,
    explorerUrl: process.env.ANCHOR_EXPLORER_URL ? trimSlash(process.env.ANCHOR_EXPLORER_URL) : null,
    // Other consortium nodes' anchoring accounts whose anchors may raise an
    // integrity alarm (this node's own anchors always can).
    trustedSubmitters: (process.env.ANCHOR_TRUSTED_SUBMITTERS || '').split(',').map((s) => s.trim()).filter(Boolean),
  },
};
