// Indicator-of-compromise (IOC) handling: type detection, refanging,
// normalisation, input validation, and the state reducer that turns ledger
// transactions into the current view of each indicator.

const net = require('net');
const { sha256 } = require('./crypto');

const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256', 'cve'];
const THREAT_TYPES = ['malware', 'phishing', 'c2', 'ransomware', 'botnet', 'exploit', 'scanner', 'spam', 'apt', 'other'];
const SEVERITIES = ['Low', 'Medium', 'High', 'Critical'];
const TLP_LEVELS = ['CLEAR', 'GREEN', 'AMBER', 'RED'];
const VERDICTS = ['confirm', 'dispute'];

const SEVERITY_RANK = { Low: 1, Medium: 2, High: 3, Critical: 4 };

// How long an indicator stays relevant without fresh activity. Infrastructure
// (IPs) is recycled quickly; file hashes and CVEs stay meaningful for longer.
const DAY_MS = 24 * 60 * 60 * 1000;
const DEFAULT_TTL_DAYS = {
  ipv4: 30,
  ipv6: 30,
  domain: 90,
  url: 90,
  email: 180,
  md5: 365,
  sha1: 365,
  sha256: 365,
  cve: 365,
};
const MAX_TTL_DAYS = 730;
const MAX_RECIPIENTS = 20;
const defaultTtlDays = (type) => DEFAULT_TTL_DAYS[type] || 90;

// Analysts share "defanged" IOCs (hxxp://evil[.]com) so they are not
// clickable. Undo that before validating.
function refang(raw) {
  return String(raw)
    .trim()
    .replace(/^hxxp(s?):\/\//i, 'http$1://')
    .replace(/^fxp:\/\//i, 'ftp://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]|\[at\]|\(at\)/gi, '@');
}

const PATTERNS = {
  md5: /^[a-f0-9]{32}$/i,
  sha1: /^[a-f0-9]{40}$/i,
  sha256: /^[a-f0-9]{64}$/i,
  cve: /^CVE-\d{4}-\d{4,7}$/i,
  email: /^[^@\s]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,63}$/i,
  url: /^(https?|ftp):\/\/[^\s/$.?#].[^\s]*$/i,
  domain: /^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i,
};

function isValidForType(type, value) {
  switch (type) {
    case 'ipv4':
      return net.isIPv4(value);
    case 'ipv6':
      return net.isIPv6(value);
    default:
      return PATTERNS[type] ? PATTERNS[type].test(value) : false;
  }
}

function detectType(raw) {
  const value = refang(raw);
  if (net.isIPv4(value)) return 'ipv4';
  if (net.isIPv6(value)) return 'ipv6';
  for (const type of ['sha256', 'sha1', 'md5', 'cve', 'url', 'email', 'domain']) {
    if (PATTERNS[type].test(value)) return type;
  }
  return null;
}

function normalizeValue(type, raw) {
  const value = refang(raw);
  switch (type) {
    case 'cve':
      return value.toUpperCase();
    case 'url': {
      try {
        const u = new URL(value);
        return u.toString();
      } catch {
        return value;
      }
    }
    case 'ipv6':
      return value.toLowerCase();
    default:
      return value.toLowerCase();
  }
}

function indicatorKey(type, value) {
  return sha256(`${type}:${value}`);
}

// The indicator a transaction affects. A sealed indicator is identified by a
// random reference, because a hash of its value could be guessed (there are
// only so many IPv4 addresses) and would reveal it.
function txIndicatorKey(tx) {
  if (!tx || !tx.payload) return null;
  if (tx.type === 'INDICATOR_SUBMIT') return indicatorKey(tx.payload.type, tx.payload.value);
  if (tx.type === 'INDICATOR_SUBMIT_SEALED') return isRef(tx.payload.ref) ? tx.payload.ref : null;
  return typeof tx.payload.key === 'string' ? tx.payload.key : null;
}
const isRef = (r) => typeof r === 'string' && /^[a-f0-9]{64}$/.test(r);

// Validate and normalise an analyst's submission. Returns either
// { ok: true, value } or { ok: false, error }.
function validateSubmission(input) {
  if (!input || typeof input !== 'object') return invalid('Submission must be an object.');
  if (typeof input.value !== 'string' || !input.value.trim()) return invalid('Indicator value is required.');
  if (input.value.length > 2048) return invalid('Indicator value is too long.');

  const type = input.type ? String(input.type).toLowerCase() : detectType(input.value);
  if (!type) return invalid(`Could not recognise "${truncate(input.value)}" as an IP, domain, URL, email, hash or CVE.`);
  if (!IOC_TYPES.includes(type)) return invalid(`Unsupported indicator type "${type}".`);

  const value = normalizeValue(type, input.value);
  if (!isValidForType(type, value)) return invalid(`"${truncate(input.value)}" is not a valid ${type}.`);

  const threatType = input.threatType ? String(input.threatType).toLowerCase() : 'other';
  if (!THREAT_TYPES.includes(threatType)) return invalid(`Unknown threat category "${threatType}".`);

  const severity = input.severity ? capitalize(String(input.severity)) : 'Medium';
  if (!SEVERITIES.includes(severity)) return invalid(`Unknown severity "${input.severity}".`);

  const tlp = input.tlp ? String(input.tlp).toUpperCase().replace('WHITE', 'CLEAR') : 'GREEN';
  if (!TLP_LEVELS.includes(tlp)) return invalid(`Unknown TLP level "${input.tlp}".`);

  let confidence = input.confidence === undefined || input.confidence === '' ? 60 : Number(input.confidence);
  if (!Number.isFinite(confidence) || confidence < 0 || confidence > 100) {
    return invalid('Confidence must be a number between 0 and 100.');
  }
  confidence = Math.round(confidence);

  const rawTags = Array.isArray(input.tags) ? input.tags : typeof input.tags === 'string' ? input.tags.split(',') : [];
  const tags = [
    ...new Set(
      rawTags
        .map((t) => String(t).trim().toLowerCase().replace(/\s+/g, '-'))
        .filter((t) => t && t.length <= 32),
    ),
  ].slice(0, 10);

  const description = typeof input.description === 'string' ? input.description.trim().slice(0, 1000) : '';

  // Optional analyst override of the default lifetime. Left out of the
  // payload when not given, so the type default applies.
  let validDays;
  if (input.validDays !== undefined && input.validDays !== null && input.validDays !== '') {
    validDays = Number(input.validDays);
    if (!Number.isInteger(validDays) || validDays < 1 || validDays > MAX_TTL_DAYS) {
      return invalid(`Valid for must be a whole number of days between 1 and ${MAX_TTL_DAYS}.`);
    }
  }

  // Encrypted TLP:AMBER: the node IDs of the organisations allowed to read
  // it. Only meaningful for AMBER; without recipients AMBER is shared with
  // every node as before.
  let recipients;
  if (tlp === 'AMBER' && input.recipients !== undefined && input.recipients !== null && input.recipients !== '') {
    const raw = Array.isArray(input.recipients) ? input.recipients : String(input.recipients).split(',');
    recipients = [...new Set(raw.map((r) => String(r).trim().toLowerCase()).filter(Boolean))];
    if (recipients.some((r) => !/^[a-f0-9]{16}$/.test(r))) return invalid('Recipients must be organisation node IDs.');
    if (recipients.length > MAX_RECIPIENTS) return invalid(`Share with at most ${MAX_RECIPIENTS} organisations.`);
  }

  const value_ = { type, value, threatType, severity, tlp, confidence, tags, description };
  if (validDays !== undefined) value_.validDays = validDays;
  if (recipients && recipients.length) value_.recipients = recipients;
  return { ok: true, value: value_ };
}

// ---------------------------------------------------------------------------
// State reducer
// ---------------------------------------------------------------------------

// Apply one confirmed transaction to the indicator it affects. Returns the
// updated indicator, or null if the transaction has no effect (for example a
// vote on an indicator that does not exist).
function applyTransaction(existing, tx, blockIndex) {
  const p = tx.payload || {};
  const node = { nodeId: tx.origin.nodeId, nodeName: tx.origin.nodeName };

  if (tx.type === 'INDICATOR_SUBMIT') {
    const report = {
      ...node,
      author: tx.author?.name || 'unknown',
      txId: tx.id,
      blockIndex,
      timestamp: tx.timestamp,
      severity: p.severity,
      confidence: p.confidence,
      threatType: p.threatType,
      description: p.description || '',
      // Peers do not re-run validateSubmission, so bound the value here too.
      validDays: Number.isInteger(p.validDays) && p.validDays >= 1 && p.validDays <= MAX_TTL_DAYS ? p.validDays : null,
    };

    if (!existing) {
      return derive({
        key: indicatorKey(p.type, p.value),
        scope: 'ledger',
        type: p.type,
        value: p.value,
        threatType: p.threatType,
        severity: p.severity,
        tlp: p.tlp,
        confidence: p.confidence,
        tags: p.tags || [],
        description: p.description || '',
        origin: node,
        reporters: [report],
        votes: [],
        revoked: null,
        firstSeen: tx.timestamp,
        lastSeen: tx.timestamp,
        blockIndex,
        txId: tx.id,
      });
    }

    const ind = clone(existing);
    const others = ind.reporters.filter((r) => r.nodeId !== node.nodeId);
    ind.reporters = [...others, report];
    // A reporting organisation corroborates by reporting, not by voting.
    ind.votes = ind.votes.filter((v) => v.nodeId !== node.nodeId);
    if (SEVERITY_RANK[p.severity] > SEVERITY_RANK[ind.severity]) ind.severity = p.severity;
    ind.confidence = Math.max(ind.confidence, p.confidence);
    ind.tags = [...new Set([...ind.tags, ...(p.tags || [])])].slice(0, 20);
    if (!ind.description && p.description) ind.description = p.description;
    if (TLP_LEVELS.indexOf(p.tlp) > TLP_LEVELS.indexOf(ind.tlp)) ind.tlp = p.tlp;
    ind.lastSeen = Math.max(ind.lastSeen, tx.timestamp);
    if (ind.revoked) ind.revoked = null;
    return derive(ind);
  }

  if (tx.type === 'INDICATOR_SUBMIT_SEALED') {
    // Every node stores the same public record: who shared it, with whom,
    // and the ciphertext. Contents are decrypted only when a recipient reads it.
    if (existing || !isRef(p.ref) || !p.sealed || typeof p.sealed !== 'object' || !Array.isArray(p.recipients)) return null;
    const validDays = Number.isInteger(p.validDays) && p.validDays >= 1 && p.validDays <= MAX_TTL_DAYS ? p.validDays : null;
    return derive({
      key: p.ref,
      scope: 'ledger',
      sealed: true,
      type: 'sealed',
      value: 'encrypted',
      threatType: 'other',
      severity: null,
      tlp: 'AMBER',
      confidence: null,
      tags: [],
      description: '',
      origin: node,
      recipients: p.recipients
        .filter((r) => r && typeof r.nodeId === 'string')
        .slice(0, MAX_RECIPIENTS + 1)
        .map((r) => ({ nodeId: r.nodeId, nodeName: typeof r.nodeName === 'string' ? r.nodeName : '' })),
      sealedPayload: p.sealed,
      reporters: [{ ...node, author: tx.author?.name || 'unknown', txId: tx.id, blockIndex, timestamp: tx.timestamp, validDays }],
      votes: [],
      revoked: null,
      firstSeen: tx.timestamp,
      lastSeen: tx.timestamp,
      blockIndex,
      txId: tx.id,
    });
  }

  if (!existing) return null;

  if (tx.type === 'INDICATOR_VOTE') {
    if (!VERDICTS.includes(p.verdict)) return null;
    // Only recipients could judge a sealed indicator, and a vote would hint
    // at its contents, so sealed indicators are not voted on.
    if (existing.sealed) return null;
    if (existing.reporters.some((r) => r.nodeId === node.nodeId)) return null;
    const ind = clone(existing);
    ind.votes = [
      ...ind.votes.filter((v) => v.nodeId !== node.nodeId),
      {
        ...node,
        author: tx.author?.name || 'unknown',
        verdict: p.verdict,
        comment: typeof p.comment === 'string' ? p.comment.slice(0, 500) : '',
        txId: tx.id,
        blockIndex,
        timestamp: tx.timestamp,
      },
    ];
    ind.lastSeen = Math.max(ind.lastSeen, tx.timestamp);
    return derive(ind);
  }

  if (tx.type === 'INDICATOR_REVOKE') {
    if (existing.origin.nodeId !== node.nodeId) return null;
    const ind = clone(existing);
    ind.revoked = {
      ...node,
      author: tx.author?.name || 'unknown',
      reason: typeof p.reason === 'string' ? p.reason.slice(0, 500) : '',
      txId: tx.id,
      timestamp: tx.timestamp,
    };
    return derive(ind);
  }

  return null;
}

// ---------------------------------------------------------------------------
// Organisation reputation and vote weights
// ---------------------------------------------------------------------------

// Reputation is earned: confirmations and corroborations from other
// organisations raise it; disputes and revocations lower it. It uses only
// unweighted counts, so it never depends on the weighted scores it feeds.
function reputationFromCounts(c) {
  const score =
    50 +
    Math.min(c.submissions || 0, 25) +
    3 * (c.confirmationsReceived || 0) +
    2 * (c.corroborations || 0) -
    6 * (c.disputesReceived || 0) -
    4 * (c.revoked || 0);
  return Math.max(0, Math.min(100, Math.round(score)));
}

// A new organisation (reputation 50) votes with weight 1.0, exactly as
// before. A trusted one counts for up to 1.5 votes; one whose reports keep
// being disputed counts for as little as 0.2.
const NEUTRAL_REPUTATION = 50;
const MIN_WEIGHT = 0.2;
const MAX_WEIGHT = 1.5;
function voteWeight(reputation) {
  const r = Number.isFinite(reputation) ? reputation : NEUTRAL_REPUTATION;
  return round2(Math.max(MIN_WEIGHT, Math.min(MAX_WEIGHT, r / NEUTRAL_REPUTATION)));
}

// Reputation of every organisation, from the shared (ledger) indicators it
// originally reported. Pure function of replicated state, so every node
// computes identical numbers.
function computeReputations(indicators) {
  const counts = new Map();
  for (const ind of indicators) {
    if (!ind || ind.scope !== 'ledger' || !ind.origin || ind.sealed) continue;
    const id = ind.origin.nodeId;
    const c = counts.get(id) || { submissions: 0, confirmationsReceived: 0, disputesReceived: 0, corroborations: 0, revoked: 0 };
    c.submissions += 1;
    c.confirmationsReceived += ind.votes.filter((v) => v.verdict === 'confirm').length;
    c.disputesReceived += ind.votes.filter((v) => v.verdict === 'dispute').length;
    c.corroborations += ind.reporters.length - 1;
    c.revoked += ind.revoked ? 1 : 0;
    counts.set(id, c);
  }
  const reps = new Map();
  for (const [id, c] of counts) reps.set(id, reputationFromCounts(c));
  return reps;
}

// Re-derive every ledger indicator with the current reputations. Run after
// each block and after a full replay; returns the indicators that changed.
function reweigh(indicators) {
  const list = [...indicators];
  const reps = computeReputations(list);
  const changed = [];
  for (const ind of list) {
    if (!ind || ind.scope !== 'ledger' || ind.sealed) continue;
    const before = canonicalWeights(ind);
    derive(ind, reps);
    if (canonicalWeights(ind) !== before) changed.push(ind);
  }
  return { reputations: reps, changed };
}

function canonicalWeights(ind) {
  return JSON.stringify([ind.score, ind.status, ind.weightedConfirmations, ind.weightedDisputes, ind.votes.map((v) => v.weight)]);
}

// Recompute the network trust score and status from reports and votes.
// Without reputations (e.g. mid-block), every vote has weight 1.
function derive(ind, reputations = null) {
  if (ind.sealed) {
    // Sealed records carry no public confidence or votes, so they have no
    // network trust score; recipients see a score from the decrypted data.
    ind.score = 0;
    ind.confirmations = 0;
    ind.disputes = 0;
    ind.weightedConfirmations = 0;
    ind.weightedDisputes = 0;
    ind.status = ind.revoked ? 'revoked' : 'active';
    return applyExpiry(ind);
  }
  const weightOf = (nodeId) => (reputations ? voteWeight(reputations.get(nodeId) ?? NEUTRAL_REPUTATION) : 1);
  ind.votes = ind.votes.map((v) => ({ ...v, weight: weightOf(v.nodeId) }));

  const confirms = ind.votes.filter((v) => v.verdict === 'confirm');
  const disputes = ind.votes.filter((v) => v.verdict === 'dispute');
  const wConfirms = round2(confirms.reduce((s, v) => s + v.weight, 0));
  const wDisputes = round2(disputes.reduce((s, v) => s + v.weight, 0));
  const corroborations = round2(ind.reporters.length - 1 + wConfirms);

  const score = Math.round(0.6 * ind.confidence + 20 + 14 * (ind.reporters.length - 1) + 12 * wConfirms - 18 * wDisputes);
  ind.score = Math.max(0, Math.min(100, score));
  // Raw counts stay unweighted: reputation is computed from them.
  ind.confirmations = confirms.length;
  ind.disputes = disputes.length;
  ind.weightedConfirmations = wConfirms;
  ind.weightedDisputes = wDisputes;

  // A dispute needs at least half a vote of weight, so a single
  // low-reputation organisation cannot mark an indicator disputed alone.
  if (ind.revoked) ind.status = 'revoked';
  else if (wDisputes >= 0.5 && wDisputes > corroborations) ind.status = 'disputed';
  else if (corroborations >= 2) ind.status = 'verified';
  else ind.status = 'active';
  return applyExpiry(ind);
}

function applyExpiry(ind) {
  // Expiry. Only transaction timestamps are used, so every node replaying
  // the chain computes the same expiresAt. A new report or a confirmation
  // resets the clock; a dispute does not.
  const activity = [
    ...ind.reporters.map((r) => r.timestamp),
    ...ind.votes.filter((v) => v.verdict === 'confirm').map((v) => v.timestamp),
  ].filter(Number.isFinite);
  ind.lastActivity = activity.length ? Math.max(...activity) : ind.lastSeen;
  ind.ttlDays = Math.max(...ind.reporters.map((r) => (Number.isInteger(r.validDays) ? r.validDays : defaultTtlDays(ind.type))));
  ind.expiresAt = ind.lastActivity + ind.ttlDays * DAY_MS;
  return ind;
}

// Time-dependent view of an indicator, applied when it is read rather than
// stored, because "now" differs between nodes and the stored state must
// stay identical everywhere. The trust score fades linearly to half its
// value as the indicator approaches expiry; after that it reads "expired".
function withFreshness(ind, now = Date.now()) {
  if (!ind) return ind;
  const ttlDays = ind.ttlDays || defaultTtlDays(ind.type);
  const lastActivity = ind.lastActivity || ind.lastSeen || ind.firstSeen || now;
  const expiresAt = ind.expiresAt || lastActivity + ttlDays * DAY_MS;
  const life = Math.max(expiresAt - lastActivity, 1);
  const elapsed = Math.min(Math.max(now - lastActivity, 0) / life, 1);
  const factor = 1 - 0.5 * elapsed;
  const baseScore = ind.baseScore ?? ind.score;
  const expired = now >= expiresAt;
  return {
    ...ind,
    baseScore,
    score: Number.isFinite(baseScore) ? Math.round(baseScore * factor) : baseScore,
    freshness: Math.round(factor * 100),
    ttlDays,
    lastActivity,
    expiresAt,
    expired,
    status: ind.status === 'revoked' ? 'revoked' : expired ? 'expired' : ind.status,
  };
}

// A recipient's view of a sealed indicator: decrypted fields merged in, and
// the ciphertext dropped from the response. Anyone else gets the public
// placeholder. `openFn(sealed, aad)` returns the plaintext or null.
function unsealView(ind, nodeId, openFn) {
  if (!ind || !ind.sealed) return ind;
  const { sealedPayload, ...pub } = ind;
  const isRecipient = (ind.recipients || []).some((r) => r.nodeId === nodeId);
  if (!isRecipient) return { ...pub, unsealed: false };
  let data = null;
  try {
    data = openFn(sealedPayload, ind.key);
  } catch {
    return { ...pub, unsealed: false, unsealError: 'Could not decrypt: the ciphertext failed authentication.' };
  }
  if (!data) return { ...pub, unsealed: false };
  const confidence = Number.isFinite(data.confidence) ? data.confidence : 60;
  return {
    ...pub,
    unsealed: true,
    type: data.type,
    value: data.value,
    threatType: data.threatType || 'other',
    severity: data.severity || 'Medium',
    confidence,
    tags: Array.isArray(data.tags) ? data.tags : [],
    description: data.description || '',
    // Same base formula as a fresh report with no votes.
    score: Math.max(0, Math.min(100, Math.round(0.6 * confidence + 20))),
    observableKey: data.type && data.value ? indicatorKey(data.type, data.value) : null,
  };
}

// MongoDB conditions for "has expired" / "has not expired" at a given time.
// Documents written before expiry existed have no expiresAt and are treated
// as current until the chain is replayed.
function expiredQuery(now = Date.now()) {
  return { expiresAt: { $lte: now } };
}
function notExpiredQuery(now = Date.now()) {
  return { $or: [{ expiresAt: { $gt: now } }, { expiresAt: { $exists: false } }, { expiresAt: null }] };
}

function replayChain(blocks) {
  const state = new Map();
  for (const block of blocks) {
    for (const tx of block.transactions) {
      const key = txIndicatorKey(tx);
      if (!key) continue;
      const next = applyTransaction(state.get(key) || null, tx, block.index);
      if (next) state.set(key, next);
    }
  }
  reweigh(state.values());
  return state;
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

// Standard STIX 2.1 TLP marking-definition IDs.
const STIX_TLP = {
  CLEAR: 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
  GREEN: 'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
  AMBER: 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  RED: 'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
};

function stixPattern(type, value) {
  const v = value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  switch (type) {
    case 'ipv4':
      return `[ipv4-addr:value = '${v}']`;
    case 'ipv6':
      return `[ipv6-addr:value = '${v}']`;
    case 'domain':
      return `[domain-name:value = '${v}']`;
    case 'url':
      return `[url:value = '${v}']`;
    case 'email':
      return `[email-addr:value = '${v}']`;
    case 'md5':
      return `[file:hashes.MD5 = '${v}']`;
    case 'sha1':
      return `[file:hashes.'SHA-1' = '${v}']`;
    case 'sha256':
      return `[file:hashes.'SHA-256' = '${v}']`;
    default:
      return null;
  }
}

function uuidFromKey(key) {
  const h = key.slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function toStixBundle(indicators) {
  const objects = indicators.map((ind) => {
    const common = {
      spec_version: '2.1',
      created: new Date(ind.firstSeen).toISOString(),
      modified: new Date(ind.lastSeen).toISOString(),
      confidence: ind.score,
      labels: [ind.threatType, `severity:${ind.severity.toLowerCase()}`, ...ind.tags],
      object_marking_refs: [STIX_TLP[ind.tlp]],
      revoked: ind.status === 'revoked',
      external_references: [
        { source_name: 'threatledger', external_id: ind.key, description: `Reported by ${ind.origin.nodeName}` },
      ],
    };
    if (ind.type === 'cve') {
      return {
        type: 'vulnerability',
        id: `vulnerability--${uuidFromKey(ind.key)}`,
        name: ind.value,
        description: ind.description,
        ...common,
        external_references: [...common.external_references, { source_name: 'cve', external_id: ind.value }],
      };
    }
    return {
      type: 'indicator',
      id: `indicator--${uuidFromKey(ind.key)}`,
      name: ind.value,
      description: ind.description,
      indicator_types: [ind.threatType === 'other' ? 'anomalous-activity' : 'malicious-activity'],
      pattern: stixPattern(ind.type, ind.value),
      pattern_type: 'stix',
      valid_from: new Date(ind.firstSeen).toISOString(),
      // STIX: the time after which the indicator should no longer be considered valid.
      ...(ind.expiresAt ? { valid_until: new Date(ind.expiresAt).toISOString() } : {}),
      ...common,
    };
  });
  return { type: 'bundle', id: `bundle--${uuidFromKey(sha256(String(Date.now())))}`, objects };
}

function csvCell(v) {
  const s = Array.isArray(v) ? v.join(';') : String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(indicators) {
  const cols = ['type', 'value', 'threatType', 'severity', 'tlp', 'score', 'status', 'tags', 'origin', 'firstSeen', 'lastSeen', 'expiresAt'];
  const rows = indicators.map((i) =>
    [
      i.type,
      i.value,
      i.threatType,
      i.severity,
      i.tlp,
      i.score,
      i.status,
      i.tags,
      i.origin?.nodeName,
      new Date(i.firstSeen).toISOString(),
      new Date(i.lastSeen).toISOString(),
      i.expiresAt ? new Date(i.expiresAt).toISOString() : '',
    ]
      .map(csvCell)
      .join(','),
  );
  return [cols.join(','), ...rows].join('\n');
}

function invalid(error) {
  return { ok: false, error };
}
function truncate(s) {
  return s.length > 60 ? `${s.slice(0, 57)}...` : s;
}
function capitalize(s) {
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}
function clone(o) {
  return structuredClone(o);
}
function round2(n) {
  return Math.round(n * 100) / 100;
}

module.exports = {
  IOC_TYPES,
  THREAT_TYPES,
  SEVERITIES,
  TLP_LEVELS,
  VERDICTS,
  DEFAULT_TTL_DAYS,
  MAX_TTL_DAYS,
  defaultTtlDays,
  withFreshness,
  expiredQuery,
  notExpiredQuery,
  refang,
  detectType,
  normalizeValue,
  indicatorKey,
  txIndicatorKey,
  unsealView,
  MAX_RECIPIENTS,
  validateSubmission,
  applyTransaction,
  derive,
  replayChain,
  reputationFromCounts,
  voteWeight,
  computeReputations,
  reweigh,
  NEUTRAL_REPUTATION,
  MIN_WEIGHT,
  MAX_WEIGHT,
  toStixBundle,
  toCsv,
};
