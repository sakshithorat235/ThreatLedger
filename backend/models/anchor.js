const mongoose = require('mongoose');

// Mirror of Anchored events on the public chain, from every node, plus this
// node's own in-flight anchoring transactions. The contract only accepts the
// first anchor of a block hash, so blockHash is unique.
const anchorSchema = new mongoose.Schema(
  {
    blockHash: { type: String, required: true, unique: true },
    height: { type: Number, required: true },
    status: { type: String, enum: ['pending', 'confirmed', 'failed'], default: 'confirmed' },
    txHash: { type: String, default: null },
    blockNumber: { type: Number, default: null },
    submitter: { type: String, default: null },
    own: { type: Boolean, default: false },
    chainId: Number,
    contract: String,
    anchoredAt: { type: Number, default: () => Date.now() },
    error: { type: String, default: null },
  },
  { versionKey: false },
);

anchorSchema.index({ height: -1 });

module.exports = mongoose.models.Anchor || mongoose.model('Anchor', anchorSchema);
