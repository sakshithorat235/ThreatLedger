const mongoose = require('mongoose');

// Materialised view of the ledger ("world state"). Ledger-scoped documents
// can always be rebuilt by replaying the chain; private (TLP:RED) documents
// live only on this node and are never broadcast.
const indicatorSchema = new mongoose.Schema(
  {
    key: { type: String, required: true },
    scope: { type: String, enum: ['ledger', 'private'], required: true },
    type: { type: String, required: true },
    value: { type: String, required: true },
    threatType: String,
    severity: String,
    tlp: String,
    confidence: Number,
    score: Number,
    status: String,
    confirmations: { type: Number, default: 0 },
    disputes: { type: Number, default: 0 },
    // Sums of reputation-weighted votes (see voteWeight in lib/indicators.js).
    weightedConfirmations: { type: Number, default: 0 },
    weightedDisputes: { type: Number, default: 0 },
    tags: [String],
    description: String,
    origin: mongoose.Schema.Types.Mixed,
    reporters: [mongoose.Schema.Types.Mixed],
    votes: [mongoose.Schema.Types.Mixed],
    revoked: { type: mongoose.Schema.Types.Mixed, default: null },
    // Encrypted TLP:AMBER: the ciphertext and who can decrypt it. Contents
    // are only decrypted in memory, when a recipient node serves a request.
    sealed: { type: Boolean, default: false },
    recipients: [mongoose.Schema.Types.Mixed],
    sealedPayload: { type: mongoose.Schema.Types.Mixed, default: null },
    firstSeen: Number,
    lastSeen: Number,
    // Expiry (derived from transaction timestamps, identical on every node).
    lastActivity: Number,
    ttlDays: Number,
    expiresAt: Number,
    blockIndex: Number,
    txId: String,
  },
  { versionKey: false, minimize: false },
);

indicatorSchema.index({ key: 1, scope: 1 }, { unique: true });
indicatorSchema.index({ lastSeen: -1 });
indicatorSchema.index({ value: 1 });
indicatorSchema.index({ expiresAt: 1 });

module.exports = mongoose.models.Indicator || mongoose.model('Indicator', indicatorSchema);
