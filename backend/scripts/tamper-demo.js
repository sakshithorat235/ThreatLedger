#!/usr/bin/env node
// Live demonstration that the ledger is tamper-evident.
//
// An "attacker" with direct database access edits a threat record that is
// already on the chain. The node's own verification immediately pinpoints
// the broken block, peers still hold the original, and the script then
// restores the record.
//
//   npm run demo:tamper                           # node 5001, seeded demo user
//   npm run demo:tamper -- --node http://localhost:5002 --email marcus@contoso-cert.test
//   npm run demo:tamper -- --yes                  # don't pause between steps
//
// Options / env:
//   --node  URL        TL_NODE      node to attack (default http://localhost:5001)
//   --mongo URI        TL_MONGO     its database (default mongodb://127.0.0.1:27027/threatledger_<port>)
//   --email / --password            a user on that node (defaults to the seeded demo account)
//   --yes                           run without pausing (always on when not a TTY)

const readline = require('node:readline/promises');
const mongoose = require('mongoose');
const { validateChain, stripBlock } = require('../lib/chain');

const args = process.argv.slice(2);
const opt = (name, env, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : process.env[env] || fallback;
};
const NODE = opt('node', 'TL_NODE', 'http://localhost:5001').replace(/\/+$/, '');
const PORT = new URL(NODE).port || '80';
const MONGO = opt('mongo', 'TL_MONGO', `mongodb://127.0.0.1:27027/threatledger_${PORT}`);
const DEMO_USERS = { 5001: 'priya@northwind.test', 5002: 'marcus@contoso-cert.test', 5003: 'elena@fabrikam-isac.test' };
const EMAIL = opt('email', 'TL_EMAIL', DEMO_USERS[PORT] || 'priya@northwind.test');
const PASSWORD = opt('password', 'TL_PASSWORD', 'threatledger');
const AUTO = args.includes('--yes') || !process.stdin.isTTY;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = paint('1');
const dim = paint('2');
const red = paint('31');
const green = paint('32');
const yellow = paint('33');
const cyan = paint('36');

const say = (s = '') => console.log(s);
const ok = (s) => say(`  ${green('✔')} ${s}`);
const bad = (s) => say(`  ${red('✖')} ${s}`);
const info = (s) => say(`  ${dim('›')} ${s}`);
let stepNo = 0;
const step = (title) => say(`\n${bold(cyan(`[${++stepNo}]`))} ${bold(title)}`);

async function pause(prompt = 'Press Enter to continue…') {
  if (AUTO) return;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  await rl.question(dim(`\n  ${prompt} `));
  rl.close();
}

async function api(path, { token, method = 'GET', body } = {}) {
  const res = await fetch(`${NODE}/api${path}`, {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

let restore = null;

async function main() {
  say(bold('\nThreatLedger tamper-evidence demo'));
  say(dim(`node ${NODE} · database ${MONGO.replace(/\/\/[^@]*@/, '//***@')}`));

  const health = await api('/health').catch(() => null);
  if (!health?.body?.success) throw new Error(`Node ${NODE} is not reachable. Start the network first (npm run dev).`);

  const login = await api('/auth/login', { method: 'POST', body: { email: EMAIL, password: PASSWORD } });
  if (!login.body.token) throw new Error(`Could not sign in as ${EMAIL} (${login.body.message}). Pass --email/--password or run npm run seed.`);
  const token = login.body.token;

  const conn = await mongoose.createConnection(MONGO, { serverSelectionTimeoutMS: 3000 }).asPromise();
  const blocks = conn.db.collection('blocks');

  try {
    // ---------------------------------------------------------------- 1
    step('The node verifies its whole chain');
    const before = await api('/ledger/verify', { token });
    if (!before.body.data?.valid) throw new Error(`Chain is already invalid: ${before.body.data?.reason}`);
    ok(`Chain intact: ${before.body.data.height + 1} blocks, ${before.body.data.transactions} transactions, every hash, Merkle root and signature re-computed in ${before.body.data.durationMs} ms`);

    // Pick the most recent block that carries a submitted indicator.
    const target = await blocks.findOne({ 'transactions.type': 'INDICATOR_SUBMIT' }, { sort: { index: -1 } });
    if (!target) throw new Error('No indicator submissions on the chain yet. Run npm run seed first.');
    const tx = target.transactions.find((t) => t.type === 'INDICATOR_SUBMIT');
    const original = tx.payload.severity;
    const forgedSeverity = original === 'Low' ? 'Critical' : 'Low';
    info(`Target: block ${bold(`#${target.index}`)} sealed by ${target.validator?.name}`);
    info(`Record: ${bold(tx.payload.value)} reported by ${tx.origin.nodeName} as ${bold(original)} severity`);
    await pause();

    // ---------------------------------------------------------------- 2
    step(`An attacker with database access rewrites history (${original} → ${forgedSeverity})`);
    restore = () =>
      blocks.updateOne({ index: target.index }, { $set: { 'transactions.$[t].payload.severity': original } }, { arrayFilters: [{ 't.id': tx.id }] });
    await blocks.updateOne(
      { index: target.index },
      { $set: { 'transactions.$[t].payload.severity': forgedSeverity } },
      { arrayFilters: [{ 't.id': tx.id }] },
    );
    say(`  ${yellow('!')} db.blocks.updateOne({ index: ${target.index} }, { $set: { "…payload.severity": "${forgedSeverity}" } })`);
    info('No API call, no signature, no trace in the application logs.');
    await pause();

    // ---------------------------------------------------------------- 3
    step('The node verifies its chain again');
    const after = await api('/ledger/verify', { token });
    const v = after.body.data;
    if (v.valid) {
      bad('Verification still passes. This should never happen.');
      process.exitCode = 1;
    } else {
      bad(`Chain BROKEN at block ${bold(`#${v.at}`)}: ${v.reason}`);
      const blk = await api(`/ledger/blocks/${target.index}`, { token });
      const view = blk.body.data.transactions.find((t) => t.id === tx.id);
      info(`Transaction ${tx.id.slice(0, 16)}… signature check: ${view.signatureValid ? green('valid') : red('INVALID')}`);
      info('The stored payload no longer hashes to the signed transaction ID. Re-computing the ID');
      info("doesn't help either: it would break the Ed25519 signature, and the attacker lacks the reporter's private key.");
      say(`\n  ${dim('Show it in the UI: Ledger → "Verify entire chain", or open block')} #${target.index}`);
    }
    await pause();

    // ---------------------------------------------------------------- 4
    step('Every other organisation still holds the authentic record');
    const self = await fetch(`${NODE}/api/p2p/info`).then((r) => r.json());
    if (!self.peers.length) info('No peers online. In a full network each peer keeps an independent copy.');
    for (const peer of self.peers) {
      try {
        const { blocks: peerChain } = await fetch(`${peer}/api/p2p/chain`, { signal: AbortSignal.timeout(8000) }).then((r) => r.json());
        const pBlock = peerChain[target.index];
        const pTx = pBlock?.transactions.find((t) => t.id === tx.id);
        const valid = validateChain(peerChain.map(stripBlock)).valid;
        if (pTx) {
          ok(`${peer} ${dim(`(${pBlock.validator?.name ? `block by ${pBlock.validator.name}` : ''})`)}: severity ${bold(pTx.payload.severity)}, chain ${valid ? green('valid') : red('invalid')}`);
        } else {
          info(`${peer}: has not received block #${target.index} yet`);
        }
      } catch (err) {
        info(`${peer}: unreachable (${err.message})`);
      }
    }
    info('A tampered node is out-voted: its copy no longer validates, while peers agree on the original.');
    await pause('Press Enter to restore the original record…');
  } finally {
    if (restore) {
      // ------------------------------------------------------------ 5
      step('Restoring the original record');
      await restore();
      const fixed = await api('/ledger/verify', { token }).catch(() => null);
      if (fixed?.body?.data?.valid) ok('Chain verifies again. Nothing was harmed.');
      else bad(`Chain still invalid after restore: ${fixed?.body?.data?.reason || 'unknown'}`);
    }
    await conn.close();
  }
  say('');
}

process.on('SIGINT', async () => {
  if (restore) {
    console.log('\nInterrupted. Restoring the original record before exiting…');
    await restore().catch(() => {});
  }
  process.exit(130);
});

main().catch((err) => {
  console.error(`\n${red('✖')} ${err.message}`);
  process.exit(1);
});
