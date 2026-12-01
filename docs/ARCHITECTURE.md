# ThreatLedger Architecture

ThreatLedger is a consortium network for sharing cyber threat intelligence
(CTI). Every participating organisation runs its **own node**: an Express API,
its own MongoDB database and its own Ed25519 key pair. Nodes replicate a
hash-chained, signed ledger of threat records over plain HTTP. No node is
special and there is no central server.

## 1. Components

```
        Browser (React + TypeScript SPA)
        ─ dashboard, indicators, review queue, lookup, verify, ledger, network
                         │  HTTPS + JWT (per node)        ▲ Server-Sent Events
                         ▼                                │ (block / chain / peer)
┌──────────────────────────── ThreatLedger node (Express) ───────────────────────────┐
│ routes/auth        register, login, me              (bcrypt, JWT, rate limit)       │
│ routes/indicators  submit, bulk, lookup, vote, revoke, export (STIX 2.1 / CSV)      │
│ routes/reviews     approval queue for analyst submissions                           │
│ routes/users       role management (admin)                                          │
│ routes/ledger      block explorer, receipts, full-chain verify                      │
│ routes/anchors     optional public-chain anchoring status                           │
│ routes/network     peers, organisations, stats                                      │
│ routes/p2p         node-to-node: info, handshake, block, chain   (signature-checked)│
│                                                                                     │
│ services/ledger    mempool → sealing → append/replace chain → materialise state     │
│ services/network   handshake, heartbeat, peer exchange, gossip, sync                │
│ services/anchor    (optional) write block hashes to an EVM smart contract           │
│ lib/chain          pure: tx/block hashing, Merkle root, validation, fork choice     │
│ lib/indicators     pure: IOC detection/refang, validation, state reducer, export    │
│ lib/crypto         SHA-256, canonical JSON, Ed25519 sign/verify, node fingerprint   │
└──────────────┬──────────────────────────────────────────────────────┬──────────────┘
               │ mongoose                                              │ HTTP JSON
               ▼                                                       ▼
   MongoDB (one database per node)                       other organisations' nodes
   users · blocks · indicators · submissions · anchors
```

The ledger logic in `lib/` is **pure**: no database, no network. Every node runs
byte-for-byte the same validation, and it is unit-tested in isolation
(`backend/test/chain.test.js`).

## 2. Data model

| Collection    | Source of truth? | Contents |
|---------------|------------------|----------|
| `blocks`      | **Yes**          | The chain exactly as signed: header, validator, signature, transactions. |
| `indicators`  | No (derived)     | Current view of each IOC. `scope: "ledger"` documents are rebuilt by replaying the chain on every start. `scope: "private"` documents hold TLP:RED records that never leave the node. |
| `users`       | Local            | Analysts of *this* organisation (bcrypt hash, role `analyst` / `reviewer` / `admin`). Never replicated. |
| `submissions` | Local            | Review queue and audit trail of analyst submissions awaiting approval. |
| `anchors`     | Local            | Optional record of block hashes written to a public chain. |

Because `indicators` is derived, a corrupted or edited indicator document is
repaired by a restart: the node replays its verified chain. An edited `blocks`
document is *detected* (see §6).

## 3. Transaction and block format

```
Transaction                                    Block
┌──────────────────────────────────┐           ┌─────────────────────────────────────┐
│ type      INDICATOR_SUBMIT |     │           │ index       n                       │
│           INDICATOR_VOTE |       │           │ timestamp   ms                      │
│           INDICATOR_REVOKE       │           │ prevHash    hash of block n-1 ──────┼──┐
│ payload   { type, value,         │           │ merkleRoot  root of tx ids          │  │
│             severity, tlp, … }   │           │ validator   { nodeId, name, pubKey }│  │
│ origin    { nodeId, nodeName,    │           │ hash        SHA-256(canonical hdr)  │  │
│             publicKey }          │           │ signature   Ed25519(hash)           │  │
│ author    { userId, name }       │           │ transactions [ tx, tx, … ]          │  │
│ timestamp ms                     │           └─────────────────────────────────────┘  │
│ id        SHA-256(canonical body)│                 ▲                                  │
│ signature Ed25519(id)            │                 └──────────── previous block ◄─────┘
└──────────────────────────────────┘
```

* **Canonical JSON** (recursively sorted keys) means every node hashes the
  same logical value to the same digest.
* **Node identity** = first 16 hex chars of SHA-256(public key). A node cannot
  claim another node's ID without its private key.
* **Genesis** is a fixed, identical block on every node, so independently
  started nodes are compatible.
* **Merkle root** over transaction IDs commits the block to its exact
  transaction set and lets a single record be proven with a short inclusion
  path (integrity receipts, `GET /api/ledger/receipt/:txId`).

### Validation rules (applied to every block from every peer)

1. `index = prev.index + 1` and `prevHash = prev.hash`
2. timestamp not before the previous block, and not more than 5 min in the future
3. Merkle root matches the transaction IDs; header hash matches; Ed25519
   signature valid for the validator's key; validator ID = fingerprint(key)
4. every transaction: ID = hash of its body, signature valid for its origin
5. **a validator may only seal its own organisation's transactions**
6. no duplicate transaction in a block or anywhere earlier in the chain (replay)

## 4. Consensus: proof-of-authority with deterministic fork choice

```
 Analyst ─► node A: validate input ─► (review queue if required) ─► sign tx ─► mempool
                                                                                  │ every BLOCK_INTERVAL_MS
                                                                                  ▼
                                                     seal block n+1 (A signs) ─► append
                                                                                  │ gossip
                         ┌────────────────────────────────────────────────────────┴───────┐
                         ▼                                                                ▼
                 node B: verify, append                                          node C: verify, append
                         │ re-gossip (duplicates ignored)                                 │
```

* **Authority:** each organisation seals blocks containing only the
  transactions it signed. Trust in content comes from signatures and
  cross-organisation votes, not from mining.
* **Gossip:** sealed blocks are pushed to all peers; peers re-gossip blocks
  they accept. **Heartbeats** (`HEARTBEAT_INTERVAL_MS`) poll peers, mark them
  online/offline and exchange peer lists (*peer exchange*), so a node that
  knows one peer discovers the rest.
* **Fork choice:** when two nodes seal at the same height, chains diverge.
  Every node prefers the **longest valid chain**, and on equal length the chain
  whose **tip hash is lowest**. The rule is deterministic, so all honest nodes
  converge. Transactions in abandoned blocks are **re-queued** by their
  originating node and re-sealed on the winning chain, so nothing is lost.
  The network tests deliberately trigger this (3+ chain switches per run).
* **Catch-up:** a node that was offline sees a better chain on its next
  heartbeat, downloads it, **re-validates it entirely**, replaces its blocks
  from the fork point and rebuilds the indicator view.
* **Self-healing on start:** a node validates its stored chain at boot and
  truncates anything after the first invalid block. It then re-syncs the
  valid remainder from peers.

## 5. Trust model for content

```
score = clamp(0, 100, round(0.6·confidence + 20 + 14·(reporters−1) + 12·confirms − 18·disputes))

status = revoked    if the original reporter revoked it
       = disputed   if disputes > 0 and disputes > (reporters − 1 + confirms)
       = verified   if (reporters − 1 + confirms) ≥ 2      (≥ 3 organisations agree)
       = active     otherwise
```

* An organisation that reported an indicator cannot also vote on it.
  Independent reports of the same IOC **merge** into one record as
  corroboration, with the highest severity and confidence kept.
* Only the first reporting organisation can revoke. Revocation is itself a
  ledger transaction, so the history stays auditable.
* Organisation reputation = clamp(0,100, 50 + min(submissions,25) +
  3·confirmations received + 2·corroborations − 6·disputes received − 4·revoked).

## 6. Security model

### What is protected and how

| Property | Mechanism |
|---|---|
| Authenticity of a record | Ed25519 signature by the reporting organisation's node key |
| Integrity of a record | Transaction ID = SHA-256 of canonical body; signature over the ID |
| Integrity of history | Hash-linked headers, Merkle roots, validator signatures; full re-verification via `GET /api/ledger/verify` |
| Tamper detection on one node | Any edit to a stored block fails verification *at that block* (see `npm run demo:tamper`) |
| Tamper resistance across nodes | Every peer holds and independently validates its own copy; invalid blocks from peers are rejected |
| Public, external evidence (optional) | Block hashes anchored to an EVM smart contract (`contracts/ThreatLedgerAnchor.sol`) |
| Single-record proof | Integrity receipt: tx + signature + Merkle path + block header, verifiable in the browser |
| Confidentiality of sensitive intel | TLP:RED records are stored locally only and never broadcast |
| User access | bcrypt (cost 12) password hashes, 8 h JWTs, rate-limited auth, role checks (analyst / reviewer / admin) |
| Quality control | Analyst submissions need reviewer/admin approval before they are signed onto the ledger |

### Threat model and assumptions

* **Attacker with write access to one node's database:** can change stored
  data, but the change is *detected*: verification fails, the block explorer
  flags the transaction, and peers keep the authentic copy. The derived
  indicator view is rebuilt from the chain on restart.
* **Malicious peer pushing forged blocks or transactions:** rejected. Bad
  signature, bad hash, wrong link, foreign transactions and replays all fail
  validation (`network.test.js` → "rejects a forged block").
* **Malicious organisation (holds a valid key):** can publish false
  intelligence under its own name. Mitigated socially, not cryptographically:
  other organisations dispute it, which lowers trust and reputation, and every
  statement is attributable and permanent.
* **Stolen user credentials:** limited to that node and that user's role.
  Analysts cannot publish without review.

### Known limitations (honest scope)

* **Proof-of-authority, not Byzantine fault tolerant.** A colluding majority of
  node operators could build a longer alternative history from the genesis.
  Optional public anchoring exposes such rewrites after the fact. It does not
  prevent them.
* Peers are accepted by URL plus a self-certified key (fingerprint). There is
  no membership allow-list or PKI yet; a production consortium would pin
  partner keys.
* Node-to-node traffic is plain HTTP in development; production needs TLS (or
  mTLS) in front of each node.
* Full-chain sync downloads the whole chain; fine at demo scale, not for very
  long chains (would need header-first sync / snapshots).
* Node private keys live on disk in `DATA_DIR` (mode 600). Production would use
  an HSM or KMS.
* The mempool is in memory; transactions signed but not yet sealed (≈ 3 s
  window) are lost if the process crashes.
