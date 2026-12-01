// Peer-to-peer layer. Nodes talk plain HTTP+JSON:
//   - handshake:   exchange signed-identity info and register each other
//   - heartbeat:   poll peers, discover new peers from their peer lists
//   - gossip:      push newly sealed blocks to every peer
//   - sync:        pull a peer's full chain when it is ahead or forked
// No node is special; any node can go offline and catch up when it returns.

const events = require('./events');
const { fingerprint, verify } = require('../lib/crypto');
const { isBetterChain } = require('../lib/chain');

class Network {
  constructor({ config, identity, ledger }) {
    this.self = config.nodeUrl;
    this.identity = identity;
    this.ledger = ledger;
    this.bootstrap = config.peers.filter((u) => u !== this.self);
    this.heartbeatIntervalMs = config.heartbeatIntervalMs;
    this.peers = new Map();
    this.syncing = new Set();
    this.lastSync = null;
  }

  info() {
    return {
      nodeId: this.identity.nodeId,
      name: this.identity.name,
      url: this.self,
      publicKey: this.identity.publicKey,
      encryptionKey: this.identity.encryptionPublicKey,
      encryptionKeySig: this.identity.encryptionKeySig,
      height: this.ledger.height,
      tipHash: this.ledger.tip?.hash,
      peers: [...this.peers.values()].filter((p) => p.status === 'online').map((p) => p.url),
    };
  }

  listPeers() {
    return [...this.peers.values()].map(({ publicKey, encryptionKey, ...p }) => ({ ...p, canReceiveSealed: !!encryptionKey }));
  }

  // Organisations that can be chosen as recipients of a sealed (encrypted)
  // indicator: known peers whose encryption key is signed by their node key.
  // Offline peers stay listed; their key is still valid.
  recipientDirectory() {
    const byNode = new Map();
    for (const p of this.peers.values()) {
      if (!p.nodeId || !p.encryptionKey) continue;
      const prev = byNode.get(p.nodeId);
      if (!prev || p.status === 'online') {
        byNode.set(p.nodeId, { nodeId: p.nodeId, name: p.name, encryptionKey: p.encryptionKey, online: p.status === 'online' });
      }
    }
    return [...byNode.values()];
  }

  async request(url, path, { method = 'GET', body, timeoutMs = 4000 } = {}) {
    const res = await fetch(`${url}${path}`, {
      method,
      headers: body ? { 'content-type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}${path}`);
    return res.json();
  }

  // Record or refresh a peer. Peers prove their node ID matches their key.
  upsertPeer(url, info, latencyMs) {
    if (!url || url === this.self) return false;
    if (!info || typeof info.publicKey !== 'string' || fingerprint(info.publicKey) !== info.nodeId) return false;
    if (info.nodeId === this.identity.nodeId) {
      // Our own address reached via another name; never peer with ourselves.
      this.peers.delete(url);
      return false;
    }
    const prev = this.peers.get(url);
    // Accept an encryption key only if it is signed by the peer's node key.
    let encryptionKey = prev?.nodeId === info.nodeId ? prev.encryptionKey || null : null;
    if (typeof info.encryptionKey === 'string' && verify(info.encryptionKey, info.encryptionKeySig, info.publicKey)) {
      encryptionKey = info.encryptionKey;
    }
    const peer = {
      url,
      nodeId: info.nodeId,
      name: info.name,
      publicKey: info.publicKey,
      encryptionKey,
      height: info.height ?? prev?.height ?? 0,
      tipHash: info.tipHash ?? prev?.tipHash ?? null,
      status: 'online',
      latencyMs: latencyMs ?? prev?.latencyMs ?? null,
      lastSeen: Date.now(),
      since: prev?.status === 'online' ? prev.since : Date.now(),
    };
    this.peers.set(url, peer);
    if (!prev || prev.status !== 'online') {
      console.log(`[network] peer online: ${peer.name} (${url})`);
      events.emit('peer', { url, name: peer.name, status: 'online' });
    }
    return true;
  }

  markOffline(url) {
    const prev = this.peers.get(url);
    if (!prev) {
      this.peers.set(url, { url, status: 'offline', lastSeen: null, height: 0, tipHash: null });
      return;
    }
    if (prev.status !== 'offline') {
      console.log(`[network] peer offline: ${prev.name || url}`);
      events.emit('peer', { url, name: prev.name, status: 'offline' });
    }
    this.peers.set(url, { ...prev, status: 'offline', latencyMs: null });
  }

  async handshake(url) {
    if (!url || url === this.self) return false;
    const t0 = Date.now();
    try {
      const info = await this.request(url, '/api/p2p/handshake', { method: 'POST', body: this.info() });
      return this.upsertPeer(url, info, Date.now() - t0);
    } catch {
      this.markOffline(url);
      return false;
    }
  }

  async start() {
    await Promise.all(this.bootstrap.map((url) => this.handshake(url)));
    await this.syncBest();
    this.timer = setInterval(() => this.heartbeat(), this.heartbeatIntervalMs);
  }

  stop() {
    clearInterval(this.timer);
  }

  async heartbeat() {
    if (this.beating) return;
    this.beating = true;
    try {
      // Bootstrap peers that never answered are retried too.
      const urls = new Set([...this.peers.keys(), ...this.bootstrap]);
      await Promise.all(
        [...urls].map(async (url) => {
          const t0 = Date.now();
          try {
            const info = await this.request(url, '/api/p2p/info');
            const wasKnown = this.peers.get(url)?.status === 'online';
            this.upsertPeer(url, info, Date.now() - t0);
            // Re-handshake so a restarted peer learns about us again.
            if (!wasKnown) await this.handshake(url);
            // Peer exchange: learn about nodes our peers know about.
            for (const other of info.peers || []) {
              if (other !== this.self && !this.peers.has(other)) await this.handshake(other);
            }
          } catch {
            this.markOffline(url);
          }
        }),
      );
      await this.syncBest();
    } finally {
      this.beating = false;
    }
  }

  async syncBest() {
    const ours = { height: this.ledger.height, tipHash: this.ledger.tip.hash };
    const ahead = [...this.peers.values()]
      .filter((p) => p.status === 'online' && p.tipHash && isBetterChain(p, ours))
      .sort((a, b) => (isBetterChain(a, b) ? -1 : 1));
    for (const peer of ahead) {
      const res = await this.syncFrom(peer.url);
      if (res?.replaced) return res;
    }
    return null;
  }

  async syncFrom(url) {
    if (this.syncing.has(url)) return null;
    this.syncing.add(url);
    try {
      const { blocks } = await this.request(url, '/api/p2p/chain', { timeoutMs: 20000 });
      const res = await this.ledger.considerChain(blocks, url);
      this.lastSync = { url, at: Date.now(), ...res };
      return res;
    } catch (err) {
      console.warn(`[network] sync from ${url} failed: ${err.message}`);
      return null;
    } finally {
      this.syncing.delete(url);
    }
  }

  broadcastBlock(block, exclude) {
    for (const peer of this.peers.values()) {
      if (peer.url === exclude || peer.status === 'offline') continue;
      this.request(peer.url, '/api/p2p/block', { method: 'POST', body: { block, from: this.self } }).catch(() =>
        this.markOffline(peer.url),
      );
    }
  }
}

module.exports = { Network };
