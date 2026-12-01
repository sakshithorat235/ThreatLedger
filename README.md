# ThreatLedger

**A decentralised network for sharing cyber threat intelligence.**

Security teams at different organisations see the same attackers, but sharing what they find usually depends on a central portal that everyone has to trust. In ThreatLedger, each organisation runs its own **node** instead. Indicators of compromise (IPs, domains, URLs, hashes, CVEs…) are **signed** by the organisation that reports them. They are sealed into a **hash-chained ledger** and replicated to every peer. Other organisations **confirm or dispute** them, and those votes drive a network trust score for each indicator and a reputation score for each contributor.

No node is special. Any node can go offline and catch up when it returns, and any member can independently re-verify the entire history.

### Project goals → where they are met

| Goal | How ThreatLedger meets it |
|---|---|
| Secure registration and login | bcrypt-hashed passwords, rate-limited auth, per-node accounts (`/api/auth`) |
| Authorised users submit threat records | Roles **analyst → reviewer → admin**. Analysts' submissions wait in a **review queue**, and only approved records are signed onto the ledger |
| Persistent storage in MongoDB | Blocks, the derived indicator view, users, review submissions and anchors each live in a collection |
| Dashboard with records and summaries | Live overview, indicator explorer, review queue, IOC lookup, block explorer, network view |
| JWT-protected private API | Every private route requires a Bearer token, and role checks read the user's *current* role from the database |
| Verifiable, tamper-evident blockchain record | Ed25519-signed transactions in hash-chained, Merkle-rooted blocks replicated across nodes, **integrity receipts verifiable in the browser**, and optional **anchoring to Ethereum** |
| Repeatable setup, tests, docs, demo | `npm run dev` / Docker Compose, 58 backend + 22 frontend tests in CI, [`docs/`](docs/) with a presentation script and a tamper demo |

---

## Features

**Ledger & consensus**
- **Ed25519-signed transactions.** Each node has a key pair, and its node ID is the fingerprint of its public key. Every submission, vote and revocation is signed, so nobody can forge or alter another organisation's report.
- **Hash-chained, Merkle-rooted blocks.** Each block commits to its transactions (Merkle root) and to the previous block's hash, and is signed by the node that sealed it.
- **Proof of authority.** Each organisation seals only *its own* transactions into blocks. Peers reject blocks that contain another node's transactions, carry bad signatures, or replay a transaction.
- **Gossip + peer exchange.** New blocks are pushed to all peers. Heartbeats share peer lists, so nodes discover each other without a central registry.
- **Deterministic fork choice.** The longest valid chain wins, and ties go to the lowest tip hash. Transactions from an abandoned branch are **re-queued**, never lost.
- **Offline catch-up / self-healing.** A node that falls behind downloads the chain from a peer and fully re-verifies it, then rebuilds its indicator view from it. On startup a node validates its own stored chain and truncates anything invalid.

**Governance & integrity**
- **Review workflow.** Analysts submit to a **review queue**. Reviewers/admins can adjust severity, TLP or confidence, then **approve & sign** (published to the ledger, with the approver recorded in the signed transaction) or **reject with a note**. Reviewer and admin submissions are auto-approved but still logged for the audit trail. Admins manage roles on the **Users** page, and you can't demote yourself or the last admin.
- **Integrity receipts.** Any recorded transaction can be exported as a `threatledger-receipt/v1` file with the signed transaction, its **Merkle inclusion proof**, the block header and signature, and every header up to the tip. The **Verify proof** page re-checks all of it **in your browser with WebCrypto**, so you don't have to trust any node. A "simulate tampering" button shows each check failing.
- **Public anchoring (Ethereum).** Nodes periodically write block hashes to the `ThreatLedgerAnchor` smart contract. Even if every consortium node colluded to rewrite history, the publicly anchored hashes would expose it. Each node continuously checks that anchored hashes still match its chain. A local Anvil chain is used by default, and any EVM network works with a private key.

**Threat intelligence**
- **TLP 2.0** (CLEAR / GREEN / AMBER / RED). **TLP:RED indicators stay on the local node** and are never written to the ledger.
- **Encrypted TLP:AMBER sharing.** Choose which organisations may read an AMBER indicator. It is end-to-end encrypted (X25519 + HKDF-SHA256 + AES-256-GCM). Every node stores and verifies the block, but only the chosen organisations can decrypt it.
- **Confirm / dispute voting** feeds the trust score, the status (active, verified, disputed, revoked, expired) and organisation reputation.
- **Reputation-weighted voting.** Each organisation's confirm/dispute votes count ×0.2 to ×1.5 depending on its reputation, so organisations with a good track record carry more weight and one whose reports keep being disputed cannot override others on its own.
- **Indicator expiry and score decay.** Every indicator has a lifetime (default by type, or set by the analyst). Its trust score fades as it ages and it reads **expired** once the lifetime passes. A new report or confirmation renews it. Exports carry the expiry date (STIX `valid_until`).
- **IOC auto-detection and refanging.** Supports IPv4, IPv6, domain, URL, email, MD5, SHA-1, SHA-256 and CVE. `hxxps://evil[.]example` just works.
- **Bulk import** of up to 500 indicators at once, with shared defaults.
- **Log lookup.** Paste raw firewall/proxy/DNS logs, and observables are extracted and checked against the ledger. Matching happens locally.
- **Export** as a **STIX 2.1** bundle (with standard TLP marking definitions) or **CSV**.

**Interface**
- **Live dashboard** over Server-Sent Events: new blocks, chain switches and peer status changes appear instantly.
- **Block explorer** showing per-block hash, Merkle and signature checks, plus a **"Verify entire chain"** button that recomputes every hash and signature.
- Per-indicator **on-chain provenance**: which block and transaction, and whether the signature is valid.
- Network view with peers, sync state, latency, an organisation reputation table and the public anchoring status.
- **Light / dark / system theme**, a grouped sidebar with a live pending-review badge, and responsive layouts down to phone width.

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

  analyst submit ─► review queue ─► reviewer approves ─► sign tx ─► (as above)

  every ~20s: block hash ─► ThreatLedgerAnchor.anchor() on Ethereum (Anvil locally)
                              └─► nodes cross-check anchored hashes against their chain
```

Each node stores:
- **`blocks`**: the chain itself, transactions stored exactly as signed.
- **`indicators`**: a materialised "world state" derived by replaying the chain (plus private TLP:RED records). Ledger-scoped indicators can always be rebuilt from the blocks.
- **`users`**: accounts, which are local to that node. The first account on a node becomes its admin, and later ones are analysts until promoted.
- **`submissions`**: the review queue and audit trail of every submission (pending, approved or rejected, by whom, when).
- **`anchors`**: a mirror of this network's anchors on the public chain.

---

## Quick start

Requires **Node.js 22+** and **Docker** (MongoDB runs in a container on host port **27027**).

```bash
npm run setup     # install root, backend, frontend and contract dependencies
npm run dev       # MongoDB + local Ethereum chain (deploys the anchor contract) + 3 nodes (5001–5003) + UI (5173)
npm run seed      # in a second terminal: demo orgs, indicators, votes and a pending review queue
```

Open **http://localhost:5173**, pick a node and sign in. The password for every demo account is `threatledger`:

| Node | Organisation | Demo login |
|---|---|---|
| http://localhost:5001 | Northwind Bank SOC | `priya@northwind.test` |
| http://localhost:5002 | Contoso CERT | `marcus@contoso-cert.test` |
| http://localhost:5003 | Fabrikam Health ISAC | `elena@fabrikam-isac.test` |
| http://localhost:5001 | Northwind Bank SOC | `sam@northwind.test` (an **analyst**: submissions need review) |

The first three are admins. Sign in as Priya to work through Sam's pending submissions in the **Review queue**.

The seed data uses reserved documentation ranges (RFC 5737 IPs, `.example` domains) and synthetic hashes. Apart from the public CVE IDs, none of it is a real IOC.

### Docker Compose (everything in containers)

```bash
docker compose up --build
```

This starts MongoDB, a local Anvil chain with the anchor contract, the three nodes (on 5001–5003, talking to each other as `node1`/`node2`/`node3`) and the UI served by nginx on **http://localhost:5173**. Then seed it with `npm run seed`.

> The chain uses the `ghcr.io/foundry-rs/foundry` image. If `docker pull` reports `denied`, a stale ghcr.io login is cached: run `docker logout ghcr.io` (or pull once with `DOCKER_CONFIG=$(mktemp -d)`).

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

**Tamper demo.** `npm run demo:tamper` plays an attacker with direct database access. It edits a stored indicator's severity in MongoDB, and you watch the node's verification fail at that exact block while peers still hold the original. Then it restores the record.

**Receipt demo.** Open an indicator, then **Verify** in its provenance timeline. All checks pass in the browser. Press **Simulate tampering** to watch the content check fail.

The step-by-step presentation script is in [`docs/DEMO.md`](docs/DEMO.md).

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

**Public anchoring** (optional; disabled unless `ANCHOR_RPC_URL` is set, which `npm run dev` does for you):

| Variable | Default | Purpose |
|---|---|---|
| `ANCHOR_RPC_URL` | *(none: disabled)* | JSON-RPC URL of the EVM chain, e.g. `http://127.0.0.1:8545` |
| `ANCHOR_CONTRACT` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` | Anchor contract (the first deployment on a fresh local chain) |
| `ANCHOR_PRIVATE_KEY` | *(none)* | Required on real networks. On local chain 31337 a dev account is used |
| `ANCHOR_DEV_ACCOUNT` | derived from `PORT` (5001→1 …) | Which local dev account the node uses |
| `ANCHOR_INTERVAL_MS` | `20000` | How often to anchor |
| `ANCHOR_DEPTH` | `1` | Anchor this many blocks behind the tip (fork safety) |
| `ANCHOR_START_BLOCK` | `0` | First chain block to scan for `Anchored` events |
| `ANCHOR_EXPLORER_URL` | *(none)* | Block explorer base URL for transaction links |
| `ANCHOR_TRUSTED_SUBMITTERS` | *(none)* | Extra accounts whose anchors may raise integrity alarms (peers' accounts are learned automatically) |

Frontend: `VITE_NODES` (see `frontend/.env.example`) sets the node URLs offered on the sign-in screen. You can also add any node URL there at runtime.

---

## Trust score & status

Computed by `derive()` in `backend/lib/indicators.js` every time an indicator changes:

```
score = clamp( round( 0.6 × confidence
                    + 20
                    + 14 × (reporters − 1)
                    + 12 × Σ weight(confirming org)
                    − 18 × Σ weight(disputing org) ), 0, 100 )

corroborations = (reporters − 1) + Σ weight(confirming org)
```

`weight` is the voter's **reputation-based vote weight** (see below). A new organisation has weight 1.0, so with no history the formula is the same as plain vote counts.

| Status | Rule |
|---|---|
| `revoked` | The original reporting organisation revoked it |
| `disputed` | weighted disputes ≥ 0.5 **and** weighted disputes > corroborations |
| `verified` | corroborations ≥ 2 (at least three organisations stand behind it) |
| `active` | otherwise |
| `expired` | not revoked, and the lifetime has passed (see below) |

Rules enforced by the state reducer:
- A second organisation reporting the same indicator counts as **corroboration**. The severity becomes the highest reported, the TLP the most restrictive, and tags are merged.
- An organisation that reported an indicator **cannot also vote** on it. Each organisation has one vote per indicator, and a newer vote replaces the older one.
- Only the organisation that **first** reported an indicator can **revoke** it.

### Expiry and decay

Infrastructure is recycled, so an IP reported months ago may now be harmless. Each indicator has a lifetime:

| Type | Default lifetime |
|---|---|
| IPv4 / IPv6 | 30 days |
| Domain / URL | 90 days |
| Email | 180 days |
| MD5 / SHA-1 / SHA-256 / CVE | 365 days |

An analyst can override it on submission with **Valid for (days)** (1–730, field `validDays`). When several organisations report the same indicator, the longest lifetime applies.

```
lastActivity = latest of: any report, any confirm vote   (disputes do not count)
expiresAt    = lastActivity + lifetime
freshness    = 1 − 0.5 × min(age / lifetime, 1)          (100% → 50% at expiry)
shown score  = round(score × freshness)
```

- `expiresAt` is calculated by the reducer from **transaction timestamps only**, so every node replaying the chain gets the same value.
- Freshness and the `expired` status depend on the current time, so they are applied when an indicator is **read** (list, detail, lookup, export, dashboard) and are never stored. Stored state stays identical across nodes.
- Expired indicators are hidden from lists and exports by default (like revoked ones). Use the **Expired** status filter, or `includeExpired=true` on the API, to see them. Lookup reports them separately from live matches.

### Organisation reputation and vote weight

**Reputation** (Network page), from the shared indicators an organisation originally reported:
`clamp(50 + min(submissions, 25) + 3 × confirmationsReceived + 2 × corroborations − 6 × disputesReceived − 4 × revoked, 0, 100)`

**Vote weight:** `clamp(reputation / 50, 0.2, 1.5)`

| Reputation | Weight | Meaning |
|---|---|---|
| 75–100 | ×1.5 | Trusted: its reports are regularly confirmed |
| 50 | ×1.0 | New organisation, no history |
| 25 | ×0.5 | Its reports are often disputed |
| ≤ 10 | ×0.2 | Minimum. Cannot mark anything disputed on its own (needs ≥ 0.5) |

- Reputation is calculated from **unweighted** counts (raw confirmations and disputes), so weights never feed back into themselves.
- It is a pure function of the replicated chain (`computeReputations` and `reweigh` in `backend/lib/indicators.js`). After every block, and after a full replay, each node re-derives scores with the new weights, so every node ends up with identical scores and statuses.
- The Network page and the scoring use the same function, so the displayed reputation is the one applied to votes.
- Limitation: a brand-new organisation starts at the neutral weight 1.0. Weighting limits the influence of organisations with a **bad** track record. It does not stop someone from adding many fresh fake nodes. That would need controlled admission of new nodes (validator governance).

---

## Encrypted TLP:AMBER sharing

TLP:AMBER means "share on a need-to-know basis". On submission, an analyst can tick which organisations may read the indicator (`recipients`: their node IDs). Without recipients, AMBER is shared with the whole network as before.

**Keys.** Besides its Ed25519 signing key, each node has an **X25519 encryption key pair**. It is generated automatically in the node's data directory (`backend/data/`, git-ignored), never in `.env`. A node advertises its encryption public key in the P2P handshake together with an **Ed25519 signature** over it. Peers accept the key only if that signature verifies against the node's identity key, so no one can slip in their own key under another organisation's name.

**Sealing** (`seal()` in `backend/lib/crypto.js`):
1. The indicator (value, type, severity, description…) is encrypted once with a random 256-bit content key using **AES-256-GCM**.
2. For each recipient, including the sender, an ephemeral **X25519** key agreement plus **HKDF-SHA256** derives a wrapping key, and the content key is encrypted for that recipient with AES-256-GCM.
3. The record's random reference is authenticated data, so ciphertext can't be moved into another record. Any change makes decryption fail.

**On the ledger** the new transaction type `INDICATOR_SUBMIT_SEALED` carries only: a random 64-hex `ref`, the recipient list, the ciphertext and an optional `validDays`. The ref is random rather than a hash of the value, because a hash of an IP address could be guessed by trying every address. The transaction is signed, hashed into the Merkle root, gossiped and validated exactly like any other, so every node verifies it without being able to read it.

**Reading.** Every node stores the same public record. When a recipient's analyst opens it, the node decrypts it **in memory for that response only**. The plaintext is never written to the indicator database, and the ciphertext is not sent to the browser. Non-recipients see "🔒 Encrypted · shared with N orgs". Lookup also matches against encrypted records the node can read.

**Limits (by design):**
- Encrypted records are not voted on and don't affect reputation, because a vote would hint at the contents.
- They don't merge with other organisations' reports of the same IOC, because that would require revealing the value.
- Server-side filters and search on value, type or severity don't see inside them.
- The recipient list itself is public.
- A recipient must be a peer this node has seen, so that its signed encryption key is known.
- All nodes must run this version: older nodes reject blocks containing the new transaction type.

## API

All private routes (`/api/indicators`, `/api/reviews`, `/api/users`, `/api/ledger`, `/api/anchors`, `/api/network`, `/api/stats`) need an `Authorization: Bearer <token>` header from login.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Node health, DB state and chain height |
| GET | `/api/node` | Public node identity and status (used by the sign-in screen) |
| POST | `/api/auth/register` | `{name, email, password}` creates an account on this node and returns a token |
| POST | `/api/auth/login` | `{email, password}` returns a token |
| GET | `/api/auth/me` | The current user |
| GET | `/api/indicators` | List with filters `q, severity, status, type, threatType, tlp, scope, origin, includeRevoked, includeExpired, sort (recent\|score\|oldest), page, limit`. Also returns pending transactions |
| POST | `/api/indicators` | Share one indicator `{value, type?, threatType, severity, tlp, confidence, tags, description}`. Analysts' submissions go to the review queue (`scope: "review"`). TLP:RED is stored privately |
| POST | `/api/indicators/bulk` | `{items: [...]}` or `{text, defaults}`, up to 500, with the same review rules |
| GET | `/api/indicators/recipients` | Organisations an encrypted TLP:AMBER indicator can be shared with (peers with a signed encryption key) |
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
| GET | `/api/ledger/receipt/:txId` | Integrity receipt (`?download=1` returns it as a file) |
| GET | `/api/ledger/receipts?key=` | Receipts for every transaction of an indicator |
| GET | `/api/reviews` | `?status=pending\|approved\|rejected&mine=true`. Analysts only see their own |
| GET | `/api/reviews/count` | `{pending}` |
| POST | `/api/reviews/:id/approve` | `{note?, overrides?}`: reviewer/admin. Re-validates, signs and publishes |
| POST | `/api/reviews/:id/reject` | `{note}` (required): reviewer/admin |
| GET | `/api/users` | Users with submission counts (admin) |
| PATCH | `/api/users/:id` | `{role}` (admin; not your own role, not the last admin) |
| GET | `/api/anchors` | Anchoring status, recent anchors and integrity result |
| GET | `/api/anchors/block/:index` | The anchor covering a block |
| GET | `/api/anchors/verify/:blockHash` | Read the contract live and compare it with this chain |
| POST | `/api/anchors/now` | Anchor immediately (admin) |
| GET | `/api/anchors/account` | Public: this node's anchoring account (used by peers) |
| GET | `/api/network` | This node, peers, last sync and organisation reputation |
| POST | `/api/network/peers` | `{url}` connects to a new peer (admin only) |
| GET | `/api/stats` | Dashboard aggregates, a 14-day timeline and recent activity |
| GET | `/api/events?token=…` | Server-Sent Events: `hello`, `block`, `chain`, `peer`, `mempool`, `review` |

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
├── docker-compose.yml        # MongoDB + Anvil chain + contract deploy + 3 nodes + web UI
├── package.json              # setup / dev / chain / seed / demo:tamper / test scripts
├── .github/workflows/ci.yml  # backend tests (with MongoDB), frontend lint/typecheck/tests/build
├── docs/                     # ARCHITECTURE.md, DEMO.md (presentation script), TESTING.md (evidence)
├── contracts/                # ThreatLedgerAnchor.sol + solc-js compile script
├── backend/                  # a ThreatLedger node (Express + MongoDB)
│   ├── server.js             # app wiring, SSE, startup/shutdown
│   ├── config.js             # environment configuration
│   ├── lib/
│   │   ├── crypto.js         # SHA-256, canonical JSON, Ed25519
│   │   ├── chain.js          # tx/blocks, Merkle, validation, fork choice (pure)
│   │   ├── proof.js          # Merkle inclusion proofs and receipts
│   │   ├── anchoring.js      # anchor policy and integrity checks (pure)
│   │   ├── anchor-artifact.json  # compiled contract ABI + bytecode
│   │   └── indicators.js     # IOC detection, validation, state reducer, STIX/CSV
│   ├── services/
│   │   ├── identity.js       # node key pair
│   │   ├── ledger.js         # chain storage, mempool, sealing, chain replacement
│   │   ├── network.js        # handshake, heartbeat, peer exchange, gossip, sync
│   │   ├── publish.js        # review queue and publishing rules
│   │   ├── anchor.js         # Ethereum anchoring service
│   │   └── events.js         # in-process event bus
│   ├── routes/               # auth, indicators, reviews, users, ledger, anchors, network/stats, p2p
│   ├── models/               # User, Block, Indicator, Submission, Anchor
│   ├── scripts/              # seed.js, tamper-demo.js, deploy-anchor.js
│   └── test/                 # unit + integration tests (helpers/harness.js runs real nodes)
└── frontend/                 # React + TypeScript + Vite UI
    └── src/
        ├── api.ts, hooks.ts, lib.ts, types.ts, verify.ts (in-browser receipt verification)
        ├── components/       # UI primitives, charts, anchoring widgets
        └── pages/            # Auth, Dashboard, Indicators, Submit, Reviews, Lookup, Verify, Ledger, Network, Users
```

---

## Testing

```bash
npm test                          # backend: 58 tests (needs MongoDB from `npm run db`)
npm --prefix frontend test        # frontend: 22 unit tests (vitest)
npm run demo:tamper               # narrated tamper-detection demo against a running node
```

The backend suites cover:
- **Unit:** canonical hashing, signature tamper detection, chain validation, cross-node sealing and replay rejection, fork choice, Merkle roots and inclusion proofs, IOC detection, the trust-score reducer, STIX export, and the anchoring policy.
- **API integration** against real nodes: auth and JWT protection on every private route, validation, provenance, voting and revoke rules, TLP:RED staying off-chain, export, the review workflow and role rules, and tamper detection.
- **Multi-node:** block propagation, fork convergence, offline catch-up, and rejection of forged peer blocks.
- **Contract:** deploy and anchor against a local chain, which is skipped when no chain is running.

GitHub Actions runs everything on each push (`.github/workflows/ci.yml`). Captured results are in [`docs/TESTING.md`](docs/TESTING.md).
