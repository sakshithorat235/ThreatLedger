// Integration-test harness: boots real ThreatLedger nodes against MongoDB.
//
// Why child processes instead of in-process apps? The models (Block,
// Indicator, User) are registered on mongoose's *default* singleton
// connection, so two nodes inside one process would share one database and
// one ledger. Spawning `node server.js` per node gives every node its own
// process, connection, database, key pair (DATA_DIR) and timers. That is
// exactly how nodes run in production, and it makes teardown and
// "take a node offline" trivial (SIGTERM).

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const mongoose = require('mongoose');

const BACKEND = path.resolve(__dirname, '..', '..');
const MONGO = (process.env.TEST_MONGO_URI || 'mongodb://127.0.0.1:27027').replace(/\/+$/, '');
const RUN_ID = `${Date.now().toString(36)}${process.pid.toString(36)}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, { timeoutMs = 20000, intervalMs = 250, label = 'condition' } = {}) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch (err) {
      last = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out after ${timeoutMs} ms waiting for ${label}${last instanceof Error ? ` (last error: ${last.message})` : ''}`);
}

// Returns null when MongoDB is reachable, or a skip reason otherwise.
async function mongoUnavailable() {
  const conn = mongoose.createConnection(`${MONGO}/admin`, { serverSelectionTimeoutMS: 2000 });
  try {
    await conn.asPromise();
    return null;
  } catch (err) {
    return `MongoDB not reachable at ${MONGO} (${err.message}). Start it with: docker compose up -d mongo`;
  } finally {
    await conn.close().catch(() => {});
  }
}

class TestNode {
  constructor({ port, name, peers = [], suite }) {
    this.port = port;
    this.name = name;
    this.url = `http://localhost:${port}`;
    this.peers = peers;
    this.dbName = `threatledger_test_${suite}_${port}_${RUN_ID}`;
    this.mongoUri = `${MONGO}/${this.dbName}`;
    this.dataDir = fs.mkdtempSync(path.join(os.tmpdir(), `tl-${port}-`));
    this.logs = [];
    this.proc = null;
    this.token = null;
    this.user = null;
  }

  async start() {
    // Refuse to start if something else already serves this port; otherwise the
    // health check below could talk to a foreign process.
    const occupied = await fetch(`${this.url}/api/health`, { signal: AbortSignal.timeout(500) }).then(
      () => true,
      () => false,
    );
    if (occupied) throw new Error(`Port ${this.port} is already in use; stop that process or set a different test port.`);

    // Drop any ANCHOR_* settings so optional Ethereum anchoring stays disabled.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('ANCHOR')));
    Object.assign(env, {
      PORT: String(this.port),
      NODE_NAME: this.name,
      NODE_URL: this.url,
      MONGODB_URI: this.mongoUri,
      PEERS: this.peers.join(','),
      DATA_DIR: this.dataDir,
      BLOCK_INTERVAL_MS: '500',
      HEARTBEAT_INTERVAL_MS: '1000',
      JWT_SECRET: `test-secret-${this.port}-${RUN_ID}`,
      // Set (to empty) so a local backend/.env cannot re-enable anchoring via dotenv.
      ANCHOR_RPC_URL: '',
    });
    this.proc = spawn(process.execPath, ['server.js'], { cwd: BACKEND, env, stdio: ['ignore', 'pipe', 'pipe'] });
    const collect = (chunk) => this.logs.push(...chunk.toString().split('\n').filter(Boolean));
    this.proc.stdout.on('data', collect);
    this.proc.stderr.on('data', collect);
    const exited = new Promise((resolve) => this.proc.once('exit', (code) => resolve(code)));
    this.exited = exited;

    await Promise.race([
      waitFor(
        async () => {
          if (this.proc.exitCode !== null) return false;
          const res = await fetch(`${this.url}/api/node`);
          return res.ok && (await res.json()).data?.name === this.name;
        },
        { timeoutMs: 20000, label: `${this.name} to boot` },
      ),
      exited.then((code) => {
        throw new Error(`${this.name} exited during startup (code ${code}):\n${this.logs.join('\n')}`);
      }),
    ]);
    return this;
  }

  async stop() {
    if (!this.proc || this.proc.exitCode !== null) return;
    this.proc.kill('SIGTERM');
    const timer = setTimeout(() => this.proc.kill('SIGKILL'), 5000);
    await this.exited;
    clearTimeout(timer);
  }

  async request(method, apiPath, { body, token = this.token, raw = false } = {}) {
    const res = await fetch(`${this.url}/api${apiPath}`, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (raw) return res;
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { text };
    }
    return { status: res.status, body: json };
  }

  get(p, opts) {
    return this.request('GET', p, opts);
  }
  post(p, body, opts = {}) {
    return this.request('POST', p, { ...opts, body });
  }

  // Register (first user on a node becomes admin) and keep the token.
  async signUp(name = `Admin ${this.port}`, email = `admin-${this.port}@test.local`, password = 'correct-horse-battery') {
    const res = await this.post('/auth/register', { name, email, password }, { token: null });
    if (res.status !== 201) throw new Error(`register failed on ${this.name}: ${res.status} ${JSON.stringify(res.body)}`);
    this.token = res.body.token;
    this.user = res.body.user;
    return res.body;
  }

  info() {
    return fetch(`${this.url}/api/p2p/info`).then((r) => r.json());
  }

  async chain() {
    return (await fetch(`${this.url}/api/p2p/chain`).then((r) => r.json())).blocks;
  }

  // Waits until an indicator with `value` is materialised from the ledger.
  async waitForIndicator(value, { timeoutMs = 20000, predicate = () => true } = {}) {
    return waitFor(
      async () => {
        const res = await this.get(`/indicators?q=${encodeURIComponent(value)}&includeRevoked=true&scope=ledger`);
        const hit = res.body.data?.find((i) => i.value === value);
        return hit && predicate(hit) ? hit : null;
      },
      { timeoutMs, label: `"${value}" on ${this.name}` },
    );
  }

  // Direct handle on this node's MongoDB, used to simulate an attacker.
  async db() {
    if (!this.conn) this.conn = await mongoose.createConnection(this.mongoUri, { serverSelectionTimeoutMS: 3000 }).asPromise();
    return this.conn.db;
  }

  async destroy() {
    await this.stop();
    try {
      const db = await this.db();
      await db.dropDatabase();
    } catch {
      /* best effort */
    }
    await this.conn?.close().catch(() => {});
    fs.rmSync(this.dataDir, { recursive: true, force: true });
  }

  dumpLogs() {
    return `--- ${this.name} logs ---\n${this.logs.slice(-60).join('\n')}`;
  }
}

// Start a fully meshed network of nodes on consecutive ports.
async function startNetwork({ basePort, count, suite, names = [] }) {
  const urls = Array.from({ length: count }, (_, i) => `http://localhost:${basePort + i}`);
  const nodes = urls.map(
    (url, i) =>
      new TestNode({
        port: basePort + i,
        name: names[i] || `Test Org ${i + 1}`,
        peers: urls.filter((u) => u !== url),
        suite,
      }),
  );
  await Promise.all(nodes.map((n) => n.start()));
  return nodes;
}

async function allTipsEqual(nodes) {
  const infos = await Promise.all(nodes.map((n) => n.info()));
  return infos.every((i) => i.tipHash === infos[0].tipHash) ? infos[0] : null;
}

module.exports = { TestNode, startNetwork, allTipsEqual, mongoUnavailable, waitFor, sleep, MONGO };
