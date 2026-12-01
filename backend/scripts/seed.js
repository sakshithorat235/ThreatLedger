// Seeds a running 3-node network with demo organisations, indicators and
// cross-organisation votes, exercising the real HTTP API end to end.
//
//   npm run seed                      # uses localhost:5001-5003
//   SEED_NODES=http://a,http://b npm run seed
//
// All indicator values use reserved documentation ranges (RFC 5737 IPs,
// .example domains) or synthetic hashes, so nothing here is a real IOC
// except the public CVE identifiers.

const { sha256 } = require('../lib/crypto');

const NODES = (process.env.SEED_NODES || 'http://localhost:5001,http://localhost:5002,http://localhost:5003')
  .split(',')
  .map((s) => s.trim());
const PASSWORD = 'threatledger';
const fakeHash = (seed, len = 64) => sha256(seed).slice(0, len);

const ORGS = [
  {
    analyst: { name: 'Priya Raman', email: 'priya@northwind.test' },
    indicators: [
      { value: 'hxxps://secure-login-northwind[.]example/verify', threatType: 'phishing', severity: 'High', confidence: 85, tags: 'credential-harvesting,banking', description: 'Credential harvesting page cloning our online banking portal. Delivered via SMS lures.' },
      { value: 'northwind-account-alerts.example', threatType: 'phishing', severity: 'High', confidence: 80, tags: 'smishing', description: 'Lookalike domain used as sender in smishing campaign.' },
      { value: 'payroll-update@hr-notice.example', threatType: 'phishing', severity: 'Medium', confidence: 70, tags: 'bec,payroll', description: 'Business email compromise sender requesting payroll bank detail changes.' },
      { value: '198.51.100.23', threatType: 'c2', severity: 'Critical', confidence: 90, tags: 'cobalt-strike,beacon', description: 'Cobalt Strike team server observed beaconing from two compromised workstations.' },
      { value: fakeHash('qakbot-loader-doc'), threatType: 'malware', severity: 'High', confidence: 75, tags: 'loader,maldoc', description: 'Macro-enabled invoice document dropping a loader.' },
      { value: '203.0.113.45', threatType: 'scanner', severity: 'Low', confidence: 55, tags: 'mass-scanning', description: 'Aggressive scanning of VPN login endpoints.' },
      { value: 'CVE-2024-3400', threatType: 'exploit', severity: 'Critical', confidence: 95, tags: 'pan-os,edge-device', description: 'Exploitation attempts against firewall GlobalProtect gateway.' },
      { value: '192.0.2.200', threatType: 'other', severity: 'Medium', tlp: 'RED', confidence: 60, tags: 'internal-investigation', description: 'Under active investigation with law enforcement. Do not share.' },
    ],
  },
  {
    analyst: { name: 'Marcus Webb', email: 'marcus@contoso-cert.test' },
    indicators: [
      { value: '198.51.100.23', threatType: 'c2', severity: 'Critical', confidence: 88, tags: 'cobalt-strike', description: 'Same team server seen in a government sector intrusion.' },
      { value: 'cdn-update-service.example.net', threatType: 'c2', severity: 'High', confidence: 82, tags: 'dns-tunneling,apt', description: 'DNS tunnelling C2 domain linked to a state-sponsored cluster.' },
      { value: 'CVE-2021-44228', threatType: 'exploit', severity: 'Critical', confidence: 99, tags: 'log4shell,java', description: 'Log4Shell exploitation still widely observed against unpatched services.' },
      { value: 'CVE-2023-4966', threatType: 'exploit', severity: 'Critical', confidence: 95, tags: 'citrix-bleed,session-hijack', description: 'Session token leakage on NetScaler appliances.' },
      { value: fakeHash('emotet-like-dll'), threatType: 'botnet', severity: 'High', confidence: 78, tags: 'botnet,dll', description: 'Botnet payload DLL distributed via ZIP attachments.' },
      { value: '203.0.113.88', threatType: 'botnet', severity: 'Medium', confidence: 65, tags: 'proxy', description: 'Residential proxy node used by botnet operators.' },
      { value: 'hxxp://files-share-docs[.]example/invoice.zip', threatType: 'malware', severity: 'High', confidence: 80, tags: 'malspam', description: 'Malspam download URL serving the botnet DLL.' },
      { value: '2001:db8:dead:beef::17', threatType: 'scanner', severity: 'Low', confidence: 50, tags: 'ipv6,recon', description: 'IPv6 reconnaissance against mail gateways.' },
    ],
  },
  {
    analyst: { name: 'Elena Novak', email: 'elena@fabrikam-isac.test' },
    indicators: [
      { value: fakeHash('lockbit-style-encryptor'), threatType: 'ransomware', severity: 'Critical', confidence: 92, tags: 'ransomware,encryptor', description: 'Ransomware encryptor recovered from a hospital imaging server.' },
      { value: 'decrypt-support-portal.example', threatType: 'ransomware', severity: 'High', confidence: 85, tags: 'ransom-note,tor-mirror', description: 'Clearnet mirror of the ransom negotiation portal.' },
      { value: '198.51.100.77', threatType: 'ransomware', severity: 'Critical', confidence: 87, tags: 'exfiltration,rclone', description: 'Exfiltration endpoint receiving rclone uploads before encryption.' },
      { value: 'cdn-update-service.example.net', threatType: 'c2', severity: 'Critical', confidence: 80, tags: 'apt', description: 'Observed in a healthcare intrusion — matches Contoso report.' },
      { value: fakeHash('mimikatz-variant', 32), threatType: 'malware', severity: 'High', confidence: 70, tags: 'credential-dumping', description: 'Credential dumping tool variant (MD5).' },
      { value: 'CVE-2024-3400', threatType: 'exploit', severity: 'Critical', confidence: 90, tags: 'edge-device', description: 'Initial access vector in two member incidents.' },
      { value: 'records-request@patient-portal.example', threatType: 'phishing', severity: 'Medium', confidence: 65, tags: 'healthcare', description: 'Phishing sender impersonating a records request service.' },
    ],
  },
];

// A second, non-admin analyst on the first node. Analysts' submissions wait
// in the review queue, so these give the queue demo content.
const REVIEW_ANALYST = { name: 'Sam Ortiz', email: 'sam@northwind.test' };
const PENDING = [
  { value: 'hxxps://northwind-mfa-reset[.]example/session', threatType: 'phishing', severity: 'High', confidence: 70, tags: 'mfa-fatigue,credential-harvesting', description: 'MFA reset lure seen in three employee inboxes this morning.' },
  { value: '198.51.100.23', threatType: 'c2', severity: 'Critical', confidence: 80, tags: 'cobalt-strike', description: 'Outbound beacons from a finance laptop; matches the team server already on the ledger.' },
  { value: '203.0.113.150', threatType: 'scanner', severity: 'Low', confidence: 40, tags: 'recon', description: 'Possible scanner, low confidence. Needs a second look before sharing.' },
];

// [voterOrgIndex, value, verdict, comment]
const VOTES = [
  [1, 'hxxps://secure-login-northwind[.]example/verify', 'confirm', 'Seen in our sinkhole data as well.'],
  [2, 'hxxps://secure-login-northwind[.]example/verify', 'confirm', ''],
  [2, '198.51.100.23', 'confirm', 'Beacon config matches.'],
  [0, 'CVE-2021-44228', 'confirm', ''],
  [2, 'CVE-2021-44228', 'confirm', 'Patched across members after alert.'],
  [0, '203.0.113.88', 'dispute', 'This is a shared hosting IP with many benign tenants.'],
  [2, '203.0.113.88', 'dispute', 'False positive for our members.'],
  [0, fakeHash('lockbit-style-encryptor'), 'confirm', ''],
  [1, fakeHash('lockbit-style-encryptor'), 'confirm', 'Matches sample from our honeypot.'],
  [1, '203.0.113.45', 'confirm', ''],
  [0, 'decrypt-support-portal.example', 'confirm', ''],
];

async function api(node, path, { method = 'GET', body, token } = {}) {
  const res = await fetch(`${node}/api${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, ...json };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function signIn(node, analyst) {
  let res = await api(node, '/auth/register', { method: 'POST', body: { ...analyst, password: PASSWORD } });
  if (res.status === 409) res = await api(node, '/auth/login', { method: 'POST', body: { email: analyst.email, password: PASSWORD } });
  if (!res.token) throw new Error(`Could not sign in on ${node}: ${res.message}`);
  return res.token;
}

async function waitFor(fn, { timeoutMs = 45000, label }) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(1000);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function main() {
  for (const node of NODES) {
    const h = await api(node, '/health').catch(() => null);
    if (!h?.success) throw new Error(`Node ${node} is not reachable. Start the network first (npm run dev from the repo root).`);
  }

  const tokens = [];
  for (let i = 0; i < ORGS.length && i < NODES.length; i++) {
    tokens[i] = await signIn(NODES[i], ORGS[i].analyst);
    const res = await api(NODES[i], '/indicators/bulk', { method: 'POST', token: tokens[i], body: { items: ORGS[i].indicators } });
    console.log(`✔ ${ORGS[i].analyst.name} @ ${NODES[i]}: ${res.accepted?.length || 0} submitted, ${res.rejected?.length || 0} rejected`);
    for (const r of res.rejected || []) console.log(`    ✖ ${r.value}: ${r.error}`);
    // Stagger organisations so their blocks don't race each other.
    await sleep(4000);
  }

  console.log('… waiting for blocks to propagate');
  const lookup = async (i, value) => {
    const res = await api(NODES[i], '/indicators/lookup', { method: 'POST', token: tokens[i], body: { values: [value] } });
    return res.results?.[0]?.match;
  };
  await waitFor(async () => (await Promise.all(VOTES.map(([i, v]) => lookup(i, v)))).every((m) => m?.scope === 'ledger'), {
    label: 'indicators to reach every node',
  });

  for (const [i, value, verdict, comment] of VOTES) {
    const match = await lookup(i, value);
    const res = await api(NODES[i], `/indicators/${match.key}/vote`, { method: 'POST', token: tokens[i], body: { verdict, comment } });
    if (!res.success) console.log(`    ✖ vote on ${value}: ${res.message}`);
  }
  console.log(`✔ cast ${VOTES.length} cross-organisation votes`);

  await sleep(5000);
  const stats = await api(NODES[0], '/stats', { token: tokens[0] });
  console.log(
    `✔ network seeded: ${stats.data.totals.indicators} shared indicators, ${stats.data.totals.blocks} blocks, ${stats.data.totals.organisations} organisations`,
  );
  // Analyst submissions for the review queue (skipped if already seeded).
  const samToken = await signIn(NODES[0], REVIEW_ANALYST);
  const queued = await api(NODES[0], '/reviews/count', { token: samToken });
  if (queued.pending) {
    console.log(`✔ review queue already has ${queued.pending} pending submissions from ${REVIEW_ANALYST.name}`);
  } else {
    const res = await api(NODES[0], '/indicators/bulk', { method: 'POST', token: samToken, body: { items: PENDING } });
    const waiting = (res.accepted || []).filter((a) => a.scope === 'review').length;
    console.log(`✔ ${REVIEW_ANALYST.name} (analyst) sent ${waiting} indicators to the review queue on ${NODES[0]}`);
  }

  console.log('\nSign in on any node with password "threatledger":');
  ORGS.forEach((o, i) => console.log(`  ${NODES[i]}  ${o.analyst.email}  (admin)`));
  console.log(`  ${NODES[0]}  ${REVIEW_ANALYST.email}  (analyst: submissions need review)`);
}

main().catch((err) => {
  console.error(`✖ ${err.message}`);
  process.exit(1);
});
