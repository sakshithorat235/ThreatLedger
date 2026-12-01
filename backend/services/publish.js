// Publishing an approved indicator: TLP:RED goes to this node's private
// store, everything else is signed and queued for the shared ledger.

const Indicator = require('../models/indicator');
const Submission = require('../models/submission');
const events = require('./events');
const { indicatorKey, applyTransaction } = require('../lib/indicators');
const { buildSealedPayload } = require('./sealed');

async function savePrivate(data, author, identity) {
  const key = indicatorKey(data.type, data.value);
  const existing = await Indicator.findOne({ key, scope: 'private' }, { _id: 0 }).lean();
  const pseudoTx = {
    id: `private-${Date.now()}`,
    type: 'INDICATOR_SUBMIT',
    payload: data,
    origin: { nodeId: identity.nodeId, nodeName: identity.name },
    author,
    timestamp: Date.now(),
  };
  const next = { ...applyTransaction(existing, pseudoTx, null), scope: 'private' };
  await Indicator.replaceOne({ key, scope: 'private' }, next, { upsert: true });
  return next;
}

// Returns { scope, key, txId?, indicator?, sealed? }.
async function publish(data, author, { ledger, identity, network }) {
  const key = indicatorKey(data.type, data.value);
  // TLP:AMBER with chosen recipients: encrypted so only they can read it.
  if (data.tlp === 'AMBER' && Array.isArray(data.recipients) && data.recipients.length) {
    const payload = buildSealedPayload(data, identity, network);
    const tx = ledger.submit({ type: 'INDICATOR_SUBMIT_SEALED', payload, author });
    return { scope: 'ledger', key: payload.ref, txId: tx.id, sealed: true, recipients: payload.recipients };
  }
  if (data.tlp === 'RED') {
    const indicator = await savePrivate(data, author, identity);
    return { scope: 'private', key, indicator };
  }
  const tx = ledger.submit({ type: 'INDICATOR_SUBMIT', payload: data, author });
  return { scope: 'ledger', key, txId: tx.id };
}

function person(user) {
  return { userId: String(user._id || user.id), name: user.name };
}

// Analyst submission → review queue.
async function enqueue(data, user, { notify = true } = {}) {
  const sub = await Submission.create({
    payload: data,
    key: indicatorKey(data.type, data.value),
    status: 'pending',
    submittedBy: person(user),
  });
  if (notify) await notifyQueue(`${user.name} submitted ${data.value.length > 40 ? `${data.value.slice(0, 37)}…` : data.value} for review`);
  return sub;
}

// Reviewer/admin submission → published directly, recorded for the audit trail.
async function recordAutoApproved(data, user, result) {
  return Submission.create({
    payload: data,
    key: result.key,
    status: 'approved',
    submittedBy: person(user),
    reviewedBy: person(user),
    reviewedAt: new Date(),
    autoApproved: true,
    scope: result.scope,
    txId: result.txId || null,
  });
}

async function notifyQueue(message) {
  const pending = await Submission.countDocuments({ status: 'pending' });
  events.emit('review', message ? { pending, message } : { pending });
  return pending;
}

const canReview = (user) => user && (user.role === 'reviewer' || user.role === 'admin');

module.exports = { savePrivate, publish, enqueue, recordAutoApproved, notifyQueue, person, canReview };
