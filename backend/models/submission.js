const mongoose = require('mongoose');

// Review queue + audit trail. Every indicator an analyst submits waits here
// until a reviewer approves (then it is signed onto the ledger) or rejects it.
// Reviewer/admin submissions are recorded as auto-approved for the audit log.
const personSchema = new mongoose.Schema({ userId: String, name: String }, { _id: false });

const submissionSchema = new mongoose.Schema(
  {
    payload: { type: mongoose.Schema.Types.Mixed, required: true },
    key: { type: String, required: true },
    status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending' },
    submittedBy: { type: personSchema, required: true },
    reviewedBy: { type: personSchema, default: null },
    reviewNote: { type: String, default: '' },
    reviewedAt: { type: Date, default: null },
    autoApproved: { type: Boolean, default: false },
    scope: { type: String, enum: ['ledger', 'private', null], default: null },
    txId: { type: String, default: null },
  },
  { timestamps: true, versionKey: false, minimize: false },
);

submissionSchema.index({ status: 1, createdAt: -1 });
submissionSchema.index({ 'submittedBy.userId': 1, status: 1 });

module.exports = mongoose.models.Submission || mongoose.model('Submission', submissionSchema);
