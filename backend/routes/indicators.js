const express = require('express');
const Indicator = require('../models/indicator');
const Block = require('../models/block');
const { verifyTx } = require('../lib/chain');
const {
  SEVERITIES,
  TLP_LEVELS,
  VERDICTS,
  validateSubmission,
  detectType,
  normalizeValue,
  indicatorKey,
  toStixBundle,
  toCsv,
  withFreshness,
  expiredQuery,
  notExpiredQuery,
} = require('../lib/indicators');

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const PROJECTION = { _id: 0 };

function author(req) {
  return { userId: req.user.id, name: req.user.name };
}

function summary(ind) {
  return {
    key: ind.key,
    scope: ind.scope,
    type: ind.type,
    value: ind.value,
    threatType: ind.threatType,
    severity: ind.severity,
    tlp: ind.tlp,
    score: ind.score,
    status: ind.status,
    origin: ind.origin,
    reporters: ind.reporters?.length || 0,
    confirmations: ind.confirmations,
    disputes: ind.disputes,
    lastSeen: ind.lastSeen,
    expiresAt: ind.expiresAt,
    freshness: ind.freshness,
  };
}

// "expired" is not stored (it depends on the current time), so it is
// translated into a query on expiresAt. Expired indicators are hidden by
// default, like revoked ones, unless asked for.
function buildFilter(q, now = Date.now()) {
  const filter = {};
  const and = [];
  if (q.scope === 'ledger' || q.scope === 'private') filter.scope = q.scope;
  if (SEVERITIES.includes(q.severity)) filter.severity = q.severity;
  if (TLP_LEVELS.includes(q.tlp)) filter.tlp = q.tlp;
  if (typeof q.type === 'string' && q.type) filter.type = q.type;
  if (typeof q.threatType === 'string' && q.threatType) filter.threatType = q.threatType;
  if (typeof q.origin === 'string' && q.origin) filter['origin.nodeId'] = q.origin;
  if (q.status === 'expired') {
    filter.status = { $ne: 'revoked' };
    and.push(expiredQuery(now));
  } else if (typeof q.status === 'string' && q.status) {
    filter.status = q.status;
    if (q.status !== 'revoked') and.push(notExpiredQuery(now));
  } else {
    if (q.includeRevoked !== 'true') filter.status = { $ne: 'revoked' };
    if (q.includeExpired !== 'true') and.push(notExpiredQuery(now));
  }
  if (typeof q.q === 'string' && q.q.trim()) {
    const rx = new RegExp(escapeRegex(q.q.trim().slice(0, 200)), 'i');
    and.push({ $or: [{ value: rx }, { description: rx }, { tags: rx }, { 'origin.nodeName': rx }] });
  }
  if (and.length) filter.$and = and;
  return filter;
}

const SORTS = {
  recent: { lastSeen: -1 },
  score: { score: -1, lastSeen: -1 },
  oldest: { firstSeen: 1 },
};

// Analysts' submissions wait for review; reviewers/admins publish directly
// (TLP:RED to this node's private store, everything else to the ledger).
const { publish, enqueue, recordAutoApproved, notifyQueue, canReview } = require('../services/publish');

const REVIEW_MESSAGE = 'Submitted for review. A reviewer must approve it before it is signed onto the shared ledger.';

module.exports = function indicatorRoutes({ auth, ledger, identity }) {
  const router = express.Router();
  router.use(auth.requireAuth);

  router.get('/', async (req, res) => {
    const filter = buildFilter(req.query);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 25, 1), 100);
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const sort = SORTS[req.query.sort] || SORTS.recent;
    const [data, total] = await Promise.all([
      Indicator.find(filter, { ...PROJECTION, reporters: 0, votes: 0 })
        .sort(sort)
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
      Indicator.countDocuments(filter),
    ]);
    // Pending transactions from this node, so analysts see their submissions immediately.
    const pending = ledger.pending().map((tx) => ({
      txId: tx.id,
      type: tx.type,
      key: tx.type === 'INDICATOR_SUBMIT' ? indicatorKey(tx.payload.type, tx.payload.value) : tx.payload.key,
      value: tx.payload.value,
      timestamp: tx.timestamp,
    }));
    const now = Date.now();
    res.json({
      success: true,
      data: data.map((ind) => withFreshness(ind, now)),
      total,
      page,
      pages: Math.max(Math.ceil(total / limit), 1),
      pending,
    });
  });

  router.get('/export', async (req, res) => {
    const filter = buildFilter({ ...req.query, scope: req.query.includePrivate === 'true' ? undefined : 'ledger' });
    const now = Date.now();
    const data = (await Indicator.find(filter, PROJECTION).sort({ lastSeen: -1 }).limit(10000).lean()).map((ind) =>
      withFreshness(ind, now),
    );
    const stamp = new Date().toISOString().slice(0, 10);
    if (req.query.format === 'csv') {
      res.set('Content-Type', 'text/csv; charset=utf-8');
      res.set('Content-Disposition', `attachment; filename="threatledger-${stamp}.csv"`);
      return res.send(toCsv(data));
    }
    res.set('Content-Disposition', `attachment; filename="threatledger-${stamp}.stix.json"`);
    return res.json(toStixBundle(data));
  });

  router.post('/lookup', async (req, res) => {
    const raw = Array.isArray(req.body?.values)
      ? req.body.values
      : String(req.body?.text || '')
          .split(/[\s,;]+/)
          .filter(Boolean);
    const inputs = [...new Set(raw.map((v) => String(v).trim()).filter(Boolean))].slice(0, 1000);

    const parsed = inputs.map((input) => {
      const type = detectType(input);
      if (!type) return { input, type: null, value: null, key: null };
      const value = normalizeValue(type, input);
      return { input, type, value, key: indicatorKey(type, value) };
    });
    const keys = parsed.filter((p) => p.key).map((p) => p.key);
    const now = Date.now();
    const found = (await Indicator.find({ key: { $in: keys } }, PROJECTION).lean()).map((ind) => withFreshness(ind, now));
    const byKey = new Map();
    for (const ind of found) {
      // Prefer the shared ledger record over a private one.
      if (!byKey.has(ind.key) || ind.scope === 'ledger') byKey.set(ind.key, ind);
    }
    const results = parsed.map((p) => ({ ...p, match: p.key && byKey.has(p.key) ? summary(byKey.get(p.key)) : null }));
    res.json({
      success: true,
      checked: results.length,
      matched: results.filter((r) => r.match && r.match.status !== 'revoked' && r.match.status !== 'expired').length,
      expired: results.filter((r) => r.match && r.match.status === 'expired').length,
      invalid: results.filter((r) => !r.type).length,
      results,
    });
  });

  router.post('/', auth.requireRole(), async (req, res) => {
    const check = validateSubmission(req.body);
    if (!check.ok) return res.status(400).json({ success: false, message: check.error });
    const data = check.value;
    const user = req.currentUser;

    if (!canReview(user)) {
      const sub = await enqueue(data, user);
      return res.status(202).json({ success: true, scope: 'review', message: REVIEW_MESSAGE, key: sub.key, submissionId: sub._id });
    }

    const result = await publish(data, author(req), { ledger, identity });
    const sub = await recordAutoApproved(data, user, result);
    if (result.scope === 'private') {
      return res.status(201).json({
        success: true,
        scope: 'private',
        message: 'TLP:RED indicator stored privately on this node. It will not be shared.',
        key: result.key,
        indicator: result.indicator,
        submissionId: sub._id,
      });
    }
    return res.status(202).json({
      success: true,
      scope: 'ledger',
      message: 'Signed and queued. It will be sealed into the next block and broadcast to all peers.',
      key: result.key,
      txId: result.txId,
      submissionId: sub._id,
    });
  });

  router.post('/bulk', auth.requireRole(), async (req, res) => {
    const defaults = req.body?.defaults || {};
    const items = Array.isArray(req.body?.items)
      ? req.body.items
      : String(req.body?.text || '')
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line && !line.startsWith('#'))
          .map((value) => ({ value }));
    if (!items.length) return res.status(400).json({ success: false, message: 'Nothing to import.' });
    if (items.length > 500) return res.status(400).json({ success: false, message: 'Import at most 500 indicators at a time.' });

    const accepted = [];
    const rejected = [];
    const seen = new Set();
    for (const item of items) {
      const check = validateSubmission({ ...defaults, ...item });
      if (!check.ok) {
        rejected.push({ value: item.value, error: check.error });
        continue;
      }
      const key = indicatorKey(check.value.type, check.value.value);
      if (seen.has(key)) {
        rejected.push({ value: item.value, error: 'Duplicate in this import.' });
        continue;
      }
      seen.add(key);
      const entry = { value: check.value.value, type: check.value.type, key };
      if (!canReview(req.currentUser)) {
        const sub = await enqueue(check.value, req.currentUser, { notify: false });
        accepted.push({ ...entry, scope: 'review', submissionId: sub._id });
      } else {
        const result = await publish(check.value, author(req), { ledger, identity });
        await recordAutoApproved(check.value, req.currentUser, result);
        accepted.push({ ...entry, scope: result.scope, ...(result.txId ? { txId: result.txId } : {}) });
      }
    }
    const reviewed = accepted.some((a) => a.scope === 'review');
    if (reviewed) await notifyQueue(`${req.currentUser.name} submitted ${accepted.length} indicators for review`);
    res.status(accepted.length ? 202 : 400).json({
      success: accepted.length > 0,
      accepted,
      rejected,
      ...(reviewed ? { message: REVIEW_MESSAGE } : {}),
    });
  });

  router.get('/:key', async (req, res) => {
    const docs = (await Indicator.find({ key: req.params.key }, PROJECTION).lean()).map((d) => withFreshness(d));
    const ind = docs.find((d) => d.scope === req.query.scope) || docs.find((d) => d.scope === 'ledger') || docs[0];
    if (!ind) return res.status(404).json({ success: false, message: 'Indicator not found.' });

    // Provenance: locate each related transaction on chain and re-verify its signature.
    let provenance = [];
    if (ind.scope === 'ledger') {
      const txIds = [...ind.reporters.map((r) => r.txId), ...ind.votes.map((v) => v.txId)];
      if (ind.revoked?.txId) txIds.push(ind.revoked.txId);
      const blocks = await Block.find(
        { 'transactions.id': { $in: txIds } },
        { _id: 0, index: 1, hash: 1, timestamp: 1, validator: 1, transactions: 1 },
      ).lean();
      for (const b of blocks) {
        for (const tx of b.transactions) {
          if (!txIds.includes(tx.id)) continue;
          provenance.push({
            txId: tx.id,
            type: tx.type,
            nodeName: tx.origin.nodeName,
            nodeId: tx.origin.nodeId,
            author: tx.author?.name,
            timestamp: tx.timestamp,
            blockIndex: b.index,
            blockHash: b.hash,
            signatureValid: verifyTx(tx).valid,
            payload: tx.payload,
          });
        }
      }
      provenance.sort((a, b) => a.timestamp - b.timestamp);
    }

    const isOwn = ind.origin?.nodeId === identity.nodeId;
    const isReporter = ind.reporters.some((r) => r.nodeId === identity.nodeId);
    const myVote = ind.votes.find((v) => v.nodeId === identity.nodeId)?.verdict || null;
    res.json({
      success: true,
      data: ind,
      provenance,
      permissions: {
        canVote: ind.scope === 'ledger' && !isReporter && ind.status !== 'revoked',
        canRevoke: isOwn && ind.status !== 'revoked',
        myVote,
      },
    });
  });

  router.post('/:key/vote', async (req, res) => {
    const { verdict, comment } = req.body || {};
    if (!VERDICTS.includes(verdict)) {
      return res.status(400).json({ success: false, message: 'Verdict must be "confirm" or "dispute".' });
    }
    const ind = await Indicator.findOne({ key: req.params.key, scope: 'ledger' }, PROJECTION).lean();
    if (!ind) return res.status(404).json({ success: false, message: 'Indicator not found on the ledger.' });
    if (ind.status === 'revoked') return res.status(400).json({ success: false, message: 'This indicator was revoked.' });
    if (ind.reporters.some((r) => r.nodeId === identity.nodeId)) {
      return res.status(400).json({
        success: false,
        message: 'Your organisation reported this indicator, so it cannot also vote on it.',
      });
    }
    const tx = ledger.submit({
      type: 'INDICATOR_VOTE',
      payload: { key: ind.key, verdict, comment: typeof comment === 'string' ? comment.trim().slice(0, 500) : '' },
      author: author(req),
    });
    res.status(202).json({ success: true, message: `Your ${verdict} vote was signed and queued.`, txId: tx.id });
  });

  router.post('/:key/revoke', async (req, res) => {
    const scope = req.query.scope === 'private' ? 'private' : 'ledger';
    const ind = await Indicator.findOne({ key: req.params.key, scope }, PROJECTION).lean();
    if (!ind) return res.status(404).json({ success: false, message: 'Indicator not found.' });
    if (scope === 'private') {
      await Indicator.deleteOne({ key: ind.key, scope: 'private' });
      return res.json({ success: true, message: 'Private indicator deleted.' });
    }
    if (ind.origin.nodeId !== identity.nodeId) {
      return res.status(403).json({ success: false, message: 'Only the organisation that first reported it can revoke it.' });
    }
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 500) : '';
    const tx = ledger.submit({ type: 'INDICATOR_REVOKE', payload: { key: ind.key, reason }, author: author(req) });
    res.status(202).json({ success: true, message: 'Revocation signed and queued.', txId: tx.id });
  });

  return router;
};
