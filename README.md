# ThreatLedger

**A decentralised network for sharing cyber threat intelligence.**

Security teams at different organisations see the same attackers, but sharing what they find usually depends on a central portal that everyone has to trust. In ThreatLedger, each organisation runs its own **node** instead. Indicators of compromise (IPs, domains, URLs, hashes, CVEs…) are **signed** by the organisation that reports them. They are sealed into a **hash-chained ledger** and replicated to every peer. Other organisations **confirm or dispute** them, and those votes drive a network trust score for each indicator and a reputation score for each contributor.

No node is special. Any node can go offline and catch up when it returns, and any member can independently re-verify the entire history.

---

## Features

**Ledger & consensus**
- **Ed25519-signed transactions.** Each node has a key pair, and its node ID is the fingerprint of its public key. Every submission, vote and revocation is signed, so nobody can forge or alter another organisation's report.
- **Hash-chained, Merkle-rooted blocks.** Each block commits to its transactions (Merkle root) and to the previous block's hash, and is signed by the node that sealed it.
- **Proof of authority.** Each organisation seals only *its own* transactions into blocks. Peers reject blocks that contain another node's transactions, carry bad signatures, or replay a transaction.
- **Gossip + peer exchange.** New blocks are pushed to all peers. Heartbeats share peer lists, so nodes discover each other without a central registry.
- **Deterministic fork choice.** The longest valid chain wins, and ties go to the lowest tip hash. Transactions from an abandoned branch are **re-queued**, never lost.
- **Offline catch-up / self-healing.** A node that falls behind downloads the chain from a peer and fully re-verifies it, then rebuilds its indicator view from it. On startup a node validates its own stored chain and truncates anything invalid.

**Threat intelligence**
- **TLP 2.0** (CLEAR / GREEN / AMBER / RED). **TLP:RED indicators stay on the local node** and are never written to the ledger.
- **Confirm / dispute voting** feeds the trust score, the status (active, verified, disputed, revoked) and organisation reputation.
- **IOC auto-detection and refanging.** Supports IPv4, IPv6, domain, URL, email, MD5, SHA-1, SHA-256 and CVE. `hxxps://evil[.]example` just works.
- **Bulk import** of up to 500 indicators at once, with shared defaults.
- **Log lookup.** Paste raw firewall/proxy/DNS logs, and observables are extracted and checked against the ledger. Matching happens locally.
- **Export** as a **STIX 2.1** bundle (with standard TLP marking definitions) or **CSV**.

**Interface**
- **Live dashboard** over Server-Sent Events: new blocks, chain switches and peer status changes appear instantly.
- **Block explorer** showing per-block hash, Merkle and signature checks, plus a **"Verify entire chain"** button that recomputes every hash and signature.
- Per-indicator **on-chain provenance**: which block and transaction, and whether the signature is valid.
- Network view with peers, sync state, latency and an organisation reputation table.

---

## Architecture

```
   Northwind Bank SOC          Contoso CERT            Fabrikam Health ISAC
  ┌──────────────────┐     ┌──────────────────┐     ┌──────────────────┐
  │  React UI        │     │  React UI        │     │  React UI        │
  │     │ REST + SSE │     │     │            │     │     │            │
  │  ┌──▼─────────┐  │     │  ┌──▼─────────┐  │     │  ┌──▼─────────┐  │
  │  │ Node :5001 │◄─┼─────┼─►│ Node :5002 │◄─┼─────┼─►│ Node :5003 │  │
  │  │ Ed25519 key│  │ P2P │  │ Ed25519 key│  │ P2P │  │ Ed25519 key│  │
  │  │ mempool    │◄─┼─────┼──┼────────────┼──┼─────┼─►│ mempool    │  │
  │  │ ledger     │  │     │  │ ledger     │  │     │  │ ledger     │  │
  │  └──┬─────────┘  │     │  └──┬─────────┘  │     │  └──┬─────────┘  │
  │  ┌──▼─────────┐  │     │  ┌──▼─────────┐  │     │  ┌──▼─────────┐  │
  │  │ MongoDB    │  │     │  │ MongoDB    │  │     │  │ MongoDB    │  │
  │  │ blocks +   │  │     │  │ blocks +   │  │     │  │ blocks +   │  │
  │  │ indicators │  │     │  │ indicators │  │     │  │ indicators │  │
  │  └────────────┘  │     │  └────────────┘  │     │  └────────────┘  │
  └──────────────────┘     └──────────────────┘     └──────────────────┘

  submit ─► sign tx ─► mempool ─► seal block (every ~3s) ─► gossip to peers
                                                              │
         peers: verify hash/Merkle/signatures ─► append ─► update indicator view
                (or, if behind/forked: fetch full chain ─► validate ─► adopt)
```

Each node stores:
- **`blocks`**: the chain itself, transactions stored exactly as signed.
- **`indicators`**: a materialised "world state" derived by replaying the chain (plus private TLP:RED records). Ledger-scoped indicators can always be rebuilt from the blocks.
- **`users`**: analyst accounts, which are local to that node. The first account on a node becomes its admin.

---

## Quick start

Requires **Node.js 22+** and **Docker** (MongoDB runs in a container on host port **27027**).

```bash
npm run setup     # install root, backend and frontend dependencies
npm run dev       # start MongoDB, 3 nodes (5001–5003) and the UI (5173)
npm run seed      # in a second terminal: demo orgs, indicators and votes
```

Open **http://localhost:5173**, pick a node and sign in. The password for every demo account is `threatledger`:

| Node | Organisation | Demo login |
|---|---|---|
| http://localhost:5001 | Northwind Bank SOC | `priya@northwind.test` |
| http://localhost:5002 | Contoso CERT | `marcus@contoso-cert.test` |
| http://localhost:5003 | Fabrikam Health ISAC | `elena@fabrikam-isac.test` |

The seed data uses reserved documentation ranges (RFC 5737 IPs, `.example` domains) and synthetic hashes. Apart from the public CVE IDs, none of it is a real IOC.

### Docker Compose (everything in containers)

```bash
docker compose up --build
```

This starts MongoDB, the three nodes (on 5001–5003, talking to each other as `node1`/`node2`/`node3`) and the UI served by nginx on **http://localhost:5173**. Then seed it with `npm run seed`.

### Running nodes individually

```bash
npm run db                           # MongoDB only
npm --prefix backend run node:1      # Northwind Bank SOC on :5001
npm --prefix backend run node:2      # Contoso CERT on :5002
npm --prefix backend run node:3      # Fabrikam Health ISAC on :5003
npm --prefix frontend run dev        # UI on :5173
```

---

## Try the decentralisation

1. Run the nodes in separate terminals (see above) and sign in on node 1.
2. Stop node 3 (`Ctrl-C` in its terminal, or `docker compose stop node3`). The **Network** page on node 1 shows it as offline.
3. Share a new indicator on node 1. It is sealed into a block and gossiped to node 2.
4. Restart node 3 (`npm --prefix backend run node:3` or `docker compose start node3`).
5. Within one heartbeat (~8s) node 3 sees it is behind, downloads the chain from a peer, re-verifies every block and adopts it. Its logs show `adopted chain from …`, and all three nodes report the same tip hash on the **Network** page.

You can also open **Ledger → Verify entire chain** on any node to recompute every hash, Merkle root and signature from scratch.

---

## Configuration

Node settings come from environment variables (see `backend/.env.example`):

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `5001` | Port the node listens on |
| `NODE_NAME` | `ThreatLedger Node <port>` | Organisation name shown to the network |
| `NODE_URL` | `http://localhost:<port>` | Public URL peers use to reach this node |
| `MONGODB_URI` | `mongodb://127.0.0.1:27027/threatledger_<port>` | Each node has its own database |
| `PEERS` | *(none)* | Comma-separated bootstrap peers; more are discovered automatically |
| `DATA_DIR` | `backend/data` | Where the node's key pair (`node-<port>.identity.json`) is stored |
| `JWT_SECRET` | derived from the node's private key | Secret for user session tokens |
| `BLOCK_INTERVAL_MS` | `3000` | How often pending transactions are sealed into a block |
| `HEARTBEAT_INTERVAL_MS` | `8000` | Peer polling, discovery and sync interval |
| `CORS_ORIGIN` | `*` | Allowed browser origins (comma-separated) |

Frontend: `VITE_NODES` (see `frontend/.env.example`) sets the node URLs offered on the sign-in screen. You can also add any node URL there at runtime.

---

## Trust score & status

Computed by `derive()` in `backend/lib/indicators.js` every time an indicator changes:

```
score = clamp( round( 0.6 × confidence
                    + 20
                    + 14 × (reporters − 1)
                    + 12 × confirmations
                    − 18 × disputes ), 0, 100 )

corroborations = (reporters − 1) + confirmations
```

| Status | Rule |
|---|---|
| `revoked` | The original reporting organisation revoked it |
| `disputed` | disputes > 0 **and** disputes > corroborations |
| `verified` | corroborations ≥ 2 (at least three organisations stand behind it) |
| `active` | otherwise |

Rules enforced by the state reducer:
- A second organisation reporting the same indicator counts as **corroboration**. The severity becomes the highest reported, the TLP the most restrictive, and tags are merged.
- An organisation that reported an indicator **cannot also vote** on it. Each organisation has one vote per indicator, and a newer vote replaces the older one.
- Only the organisation that **first** reported an indicator can **revoke** it.

**Organisation reputation** (Network page):
`clamp(50 + min(submissions, 25) + 3 × confirmationsReceived + 2 × corroborations − 6 × disputesReceived − 4 × revoked, 0, 100)`

---

## API

All `/api/indicators`, `/api/ledger`, `/api/network` and `/api/stats` routes need a `Authorization: Bearer <token>` header from login.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Node health, DB state and chain height |
| GET | `/api/node` | Public node identity and status (used by the sign-in screen) |
| POST | `/api/auth/register` | `{name, email, password}` creates an account on this node and returns a token |
| POST | `/api/auth/login` | `{email, password}` returns a token |
| GET | `/api/auth/me` | The current user |
| GET | `/api/indicators` | List with filters `q, severity, status, type, threatType, tlp, scope, origin, includeRevoked, sort (recent\|score\|oldest), page, limit`. Also returns pending transactions |
| POST | `/api/indicators` | Share one indicator `{value, type?, threatType, severity, tlp, confidence, tags, description}`. TLP:RED is stored privately |
| POST | `/api/indicators/bulk` | `{items: [...]}` or `{text, defaults}`, up to 500 |
| POST | `/api/indicators/lookup` | `{values: [...]}` or `{text}`: checks observables against the ledger |
| GET | `/api/indicators/export` | `?format=stix` (STIX 2.1 bundle) or `?format=csv`, same filters as the list |
| GET | `/api/indicators/:key` | Details, on-chain provenance with signature checks, and vote/revoke permissions |
| POST | `/api/indicators/:key/vote` | `{verdict: "confirm"\|"dispute", comment}` |
| POST | `/api/indicators/:key/revoke` | `{reason}`. Ledger revocation by the original reporter; `?scope=private` deletes a private record |
| GET | `/api/ledger/blocks` | Paginated block summaries (newest first) |
| GET | `/api/ledger/blocks/:index` | Full block (by index or hash) with hash/Merkle/signature checks |
| GET | `/api/ledger/tx/:id` | A transaction, its block and confirmation count (or pending) |
| GET | `/api/ledger/pending` | This node's mempool |
| GET | `/api/ledger/verify` | Re-verify the entire chain |
| GET | `/api/network` | This node, peers, last sync and organisation reputation |
| POST | `/api/network/peers` | `{url}` connects to a new peer (admin only) |
| GET | `/api/stats` | Dashboard aggregates, a 14-day timeline and recent activity |
| GET | `/api/events?token=…` | Server-Sent Events: `hello`, `block`, `chain`, `peer`, `mempool` |

**Peer-to-peer** endpoints need no user login. Every block and transaction is verified by signature instead:

| Method | Path | Description |
|---|---|---|
| GET | `/api/p2p/info` | Identity, height, tip hash and known online peers |
| POST | `/api/p2p/handshake` | Exchange identities and register each other as peers |
| POST | `/api/p2p/block` | `{block, from}`: receive a gossiped block |
| GET | `/api/p2p/chain` | The full chain, for syncing |

---

## Project layout

```
ThreatLedger/
├── docker-compose.yml        # MongoDB + 3 nodes + web UI
├── package.json              # setup / dev / seed / test scripts
├── backend/                  # a ThreatLedger node (Express + MongoDB)
│   ├── server.js             # app wiring, SSE, startup/shutdown
│   ├── config.js             # environment configuration
│   ├── lib/
│   │   ├── crypto.js         # SHA-256, canonical JSON, Ed25519
│   │   ├── chain.js          # tx/blocks, Merkle, validation, fork choice (pure)
│   │   └── indicators.js     # IOC detection, validation, state reducer, STIX/CSV
│   ├── services/
│   │   ├── identity.js       # node key pair
│   │   ├── ledger.js         # chain storage, mempool, sealing, chain replacement
│   │   ├── network.js        # handshake, heartbeat, peer exchange, gossip, sync
│   │   └── events.js         # in-process event bus
│   ├── routes/               # auth, indicators, ledger, network/stats, p2p
│   ├── models/               # User, Block, Indicator
│   ├── scripts/seed.js       # multi-node demo data via the real API
│   └── test/chain.test.js    # unit tests
└── frontend/                 # React + TypeScript + Vite UI
    └── src/
        ├── api.ts, hooks.ts, lib.ts, types.ts
        ├── components/       # UI primitives, charts
        └── pages/            # Auth, Dashboard, Indicators, Submit, Lookup, Ledger, Network
```

---

## Testing

```bash
npm test
```

The unit tests (`node --test`) cover canonical hashing, signature tamper detection, chain validation, rejection of cross-node sealing and replayed transactions, fork choice, Merkle roots, IOC detection/refanging, the trust-score and voting reducer, and STIX export.
