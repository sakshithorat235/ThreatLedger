const mongoose = require('mongoose');

// One block of the hash-chained ledger. Transactions are stored exactly as
// they were signed (Mixed) so hashes can be re-verified at any time.
const blockSchema = new mongoose.Schema(
  {
    index: { type: Number, required: true, unique: true },
    hash: { type: String, required: true, unique: true },
    prevHash: { type: String, required: true },
    timestamp: { type: Number, required: true },
    merkleRoot: { type: String, required: true },
    validator: { type: mongoose.Schema.Types.Mixed, default: null },
    signature: { type: String, default: null },
    transactions: { type: [mongoose.Schema.Types.Mixed], default: [] },
  },
  { versionKey: false, minimize: false },
);

blockSchema.index({ 'transactions.id': 1 });
blockSchema.index({ 'validator.nodeId': 1 });

module.exports = mongoose.models.Block || mongoose.model('Block', blockSchema);
