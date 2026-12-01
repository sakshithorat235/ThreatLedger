// Review queue: analysts' submissions wait here until a reviewer or admin
// approves them (signed onto the ledger, or stored privately for TLP:RED)
// or rejects them with a note. Every decision is kept as an audit trail.

const express = require('express');
const mongoose = require('mongoose');
const Submission = require('../models/submission');
const Indicator = require('../models/indicator');
const { validateSubmission } = require('../lib/indicators');
const { publish, notifyQueue, person, canReview } = require('../services/publish');

const STATUSES = ['pending', 'approved', 'rejected'];
const OVERRIDABLE = ['severity', 'tlp', 'confidence', 'threatType', 'tags', 'description'];

function view(sub) {
  return {
    id: sub._id,
    status: sub.status,
    key: sub.key,
    payload: sub.payload,
    submittedBy: sub.submittedBy,
    reviewedBy: sub.reviewedBy,
    reviewNote: sub.reviewNote,
    reviewedAt: sub.reviewedAt,
    autoApproved: sub.autoApproved,
    scope: sub.scope,
    txId: sub.txId,
    createdAt: sub.createdAt,
  };
}

module.exports = function reviewRoutes({ auth, ledger, identity, network }) {
  const router = express.Router();
  router.use(auth.requireAuth, auth.requireRole());

  // Analysts only ever see their own submissions.
  function visibility(req) {
    const own = !canReview(req.currentUser) || req.query.mine === 'true';
    return own ? { 'submittedBy.userId': String(req.currentUser._id) } : {};
  }

  router.get('/', async (req, res) => {
    const base = visibility(req);
    const status = STATUSES.includes(req.query.status) ? req.query.status : 'pending';
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const filter = { ...base, status };
    // Pending: oldest first (work the queue in order). History: newest first.
    const sort = status === 'pending' ? { createdAt: 1 } : { reviewedAt: -1, createdAt: -1 };

    const [docs, total, countRows] = await Promise.all([
      Submission.find(filter).sort(sort).skip((page - 1) * limit).limit(limit).lean(),
      Submission.countDocuments(filter),
      Submission.aggregate([{ $match: base }, { $group: { _id: '$status', count: { $sum: 1 } } }]),
    ]);

    // For pending items, show what is already known about the indicator so
    // reviewers can see whether approving corroborates an existing report.
    const keys = docs.filter((d) => d.status === 'pending').map((d) => d.key);
    const existing = keys.length
      ? await Indicator.find(
          { key: { $in: keys } },
          { _id: 0, key: 1, scope: 1, status: 1, score: 1, severity: 1, 'reporters.nodeId': 1, 'reporters.nodeName': 1 },
        ).lean()
      : [];
    const byKey = new Map();
    for (const ind of existing) {
      const entry = byKey.get(ind.key) || {};
      entry[ind.scope] = ind;
      byKey.set(ind.key, entry);
    }

    const data = docs.map((d) => {
      const out = view(d);
      const known = byKey.get(d.key);
      if (known?.ledger) {
        const reporters = known.ledger.reporters || [];
        out.onLedger = {
          status: known.ledger.status,
          score: known.ledger.score,
          severity: known.ledger.severity,
          reporters: reporters.map((r) => r.nodeName),
          reportedByUs: reporters.some((r) => r.nodeId === identity.nodeId),
        };
      }
      if (known?.private) out.privateCopy = true;
      return out;
    });

    const counts = Object.fromEntries(STATUSES.map((s) => [s, countRows.find((c) => c._id === s)?.count || 0]));
    res.json({ success: true, data, total, page, pages: Math.max(Math.ceil(total / limit), 1), counts, canReview: canReview(req.currentUser) });
  });

  router.get('/count', async (req, res) => {
    const pending = await Submission.countDocuments({ ...visibility(req), status: 'pending' });
    res.json({ success: true, pending });
  });

  async function loadPending(req, res) {
    if (!mongoose.isValidObjectId(req.params.id)) {
      res.status(404).json({ success: false, message: 'Submission not found.' });
      return null;
    }
    const sub = await Submission.findById(req.params.id).lean();
    if (!sub) {
      res.status(404).json({ success: false, message: 'Submission not found.' });
      return null;
    }
    if (sub.status !== 'pending') {
      res.status(409).json({ success: false, message: `This submission was already ${sub.status}.` });
      return null;
    }
    return sub;
  }

  router.post('/:id/approve', auth.requireRole('reviewer', 'admin'), async (req, res) => {
    const sub = await loadPending(req, res);
    if (!sub) return;

    const overrides = req.body?.overrides && typeof req.body.overrides === 'object' ? req.body.overrides : {};
    const merged = { ...sub.payload };
    for (const k of OVERRIDABLE) if (overrides[k] !== undefined) merged[k] = overrides[k];
    const check = validateSubmission(merged);
    if (!check.ok) return res.status(400).json({ success: false, message: check.error });

    const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 500) : '';
    const reviewer = person(req.currentUser);

    // Claim atomically so two reviewers can never publish the same submission.
    const claimed = await Submission.findOneAndUpdate(
      { _id: sub._id, status: 'pending' },
      { $set: { status: 'approved', payload: check.value, reviewedBy: reviewer, reviewNote: note, reviewedAt: new Date() } },
      { returnDocument: 'after' },
    ).lean();
    if (!claimed) return res.status(409).json({ success: false, message: 'Another reviewer already processed this submission.' });

    let result;
    try {
      // The original analyst is the author; the approving reviewer is recorded
      // alongside so the approval itself is part of the signed record.
      const author = { ...sub.submittedBy, approvedBy: reviewer.name };
      result = await publish(check.value, author, { ledger, identity, network });
    } catch (err) {
      await Submission.updateOne(
        { _id: sub._id },
        { $set: { status: 'pending', payload: sub.payload, reviewedBy: null, reviewNote: '', reviewedAt: null } },
      );
      if (err.userMessage) return res.status(400).json({ success: false, message: err.userMessage });
      throw err;
    }
    const updated = await Submission.findByIdAndUpdate(
      sub._id,
      { $set: { scope: result.scope, txId: result.txId || null, key: result.key } },
      { returnDocument: 'after' },
    ).lean();
    await notifyQueue();

    res.json({
      success: true,
      message:
        result.scope === 'private'
          ? 'Approved. Stored privately on this node (TLP:RED).'
          : result.sealed
            ? `Approved. Encrypted for ${result.recipients.length - 1} organisation(s), signed and queued for the next block.`
            : 'Approved. Signed and queued for the next block.',
      data: view(updated),
    });
  });

  router.post('/:id/reject', auth.requireRole('reviewer', 'admin'), async (req, res) => {
    const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 500) : '';
    if (note.length < 3) return res.status(400).json({ success: false, message: 'Please explain why this submission is rejected.' });
    const sub = await loadPending(req, res);
    if (!sub) return;

    const updated = await Submission.findOneAndUpdate(
      { _id: sub._id, status: 'pending' },
      { $set: { status: 'rejected', reviewedBy: person(req.currentUser), reviewNote: note, reviewedAt: new Date() } },
      { returnDocument: 'after' },
    ).lean();
    if (!updated) return res.status(409).json({ success: false, message: 'Another reviewer already processed this submission.' });
    await notifyQueue();
    res.json({ success: true, message: 'Submission rejected.', data: view(updated) });
  });

  return router;
};
