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

  return { ok: true, value: { type, value, threatType, severity, tlp, confidence, tags, description } };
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

  if (!existing) return null;

  if (tx.type === 'INDICATOR_VOTE') {
    if (!VERDICTS.includes(p.verdict)) return null;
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

// Recompute the network trust score and status from reports and votes.
function derive(ind) {
  const confirms = ind.votes.filter((v) => v.verdict === 'confirm').length;
  const disputes = ind.votes.filter((v) => v.verdict === 'dispute').length;
  const corroborations = ind.reporters.length - 1 + confirms;

  const score = Math.round(0.6 * ind.confidence + 20 + 14 * (ind.reporters.length - 1) + 12 * confirms - 18 * disputes);
  ind.score = Math.max(0, Math.min(100, score));
  ind.confirmations = confirms;
  ind.disputes = disputes;

  if (ind.revoked) ind.status = 'revoked';
  else if (disputes > 0 && disputes > corroborations) ind.status = 'disputed';
  else if (corroborations >= 2) ind.status = 'verified';
  else ind.status = 'active';
  return ind;
}

function replayChain(blocks) {
  const state = new Map();
  for (const block of blocks) {
    for (const tx of block.transactions) {
      const key = tx.type === 'INDICATOR_SUBMIT' ? indicatorKey(tx.payload.type, tx.payload.value) : tx.payload?.key;
      if (!key) continue;
      const next = applyTransaction(state.get(key) || null, tx, block.index);
      if (next) state.set(key, next);
    }
  }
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
  const cols = ['type', 'value', 'threatType', 'severity', 'tlp', 'score', 'status', 'tags', 'origin', 'firstSeen', 'lastSeen'];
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

module.exports = {
  IOC_TYPES,
  THREAT_TYPES,
  SEVERITIES,
  TLP_LEVELS,
  VERDICTS,
  refang,
  detectType,
  normalizeValue,
  indicatorKey,
  validateSubmission,
  applyTransaction,
  derive,
  replayChain,
  toStixBundle,
  toCsv,
};
