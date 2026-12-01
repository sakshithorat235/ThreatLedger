# Testing ThreatLedger

## How to run

```bash
docker compose up -d mongo     # integration tests need MongoDB (127.0.0.1:27027)

npm test                       # from the repo root: the whole backend suite
cd backend && npm test         # same
cd backend && node --test test/network.test.js   # a single file

cd frontend && npm test        # vitest unit tests
cd frontend && npm run lint && npx tsc -b && npm run build

npm run demo:tamper            # interactive tamper-evidence demo (needs npm run dev + seed)
```

* Integration tests read `TEST_MONGO_URI` (default `mongodb://127.0.0.1:27027`).
  If MongoDB is unreachable those suites are **skipped** with a message, not
  failed.
* Test nodes use ports **5401** (API suite) and **5402-5404** (network suite)
  by default. Override with `TEST_API_PORT` / `TEST_NETWORK_PORT`. The harness
  refuses to start on a port that is already in use.
* Every test node gets its own database (`threatledger_test_<suite>_<port>_<run>`)
  and a temporary key directory, and both are deleted afterwards.
* CI: `.github/workflows/ci.yml` runs the backend suite against a `mongo:8.0`
  service container, then frontend lint, typecheck, unit tests and build, on
  every push to `main` and every pull request.

## What is tested

### Harness (`backend/test/helpers/harness.js`)
Each test node is a real `node server.js` **child process** with its own
MongoDB database, Ed25519 key pair, timers and port. In-process apps were
ruled out because the mongoose models live on the default singleton
connection, so two nodes in one process would share one database. Child
processes mirror production exactly and make "take a node offline" a plain
`SIGTERM`. Block and heartbeat intervals are shortened (500 ms / 1 s) so the
suites run in seconds.

| Suite | Kind | What it proves |
|---|---|---|
| `chain.test.js` | unit | canonical JSON; tx signatures detect tampering and forged origins; chain validation catches edits; a node can't seal another node's tx; replay rejected; fork-choice rule; Merkle root sensitivity; IOC detection/refang; trust reducer (corroboration, votes, disputes, revocation); STIX patterns |
| `api.test.js` | integration (1 node) | public vs private endpoints; registration validation; first user = admin; duplicate email (case-insensitive) → 409; wrong password / unknown user → identical 401; **every private route rejects missing and forged JWTs**; invalid IOCs → 400; defanged URL refanged, signed and **sealed into a block**; provenance `signatureValid`; reporter can't vote; lookup; STIX 2.1 + CSV export; **TLP:RED never reaches the chain**; bulk import; revocation rules; stats; full-chain verify; **TAMPER: editing a stored transaction in MongoDB is detected at that block** and flagged in the block explorer; **TAMPER: header edit breaks the hash link**; indicator state rebuilt from the chain after restart |
| `network.test.js` | integration (3 nodes) | peer discovery and shared genesis; block propagation to all peers; cross-organisation votes reach every node and flip status to *verified*; independent reports merge as corroboration; **concurrent sealing forks converge to one chain with every transaction present exactly once** (re-queue works); **offline node catches up** after restart and re-verifies; **forged block pushed by a peer is rejected** |
| `reviews.test.js` | integration | review workflow and role management (approval queue, reviewer/admin permissions) |
| `proof.test.js` | unit | Merkle inclusion proofs for many tree sizes; tampered leaves/paths/roots rejected; integrity receipts |
| `anchor.test.js` | unit + local chain | anchor scheduling, coverage, rewritten-history detection; the contract round-trip runs only when a local EVM chain answers on `:8545` (`npm run chain`), otherwise it is skipped (as in CI) |
| `frontend/src/lib.test.ts` | unit (vitest) | refang, IOC type detection (positive and negative cases), relative time, truncation and formatting helpers |

## Captured results (test evidence)

Run on 2026-12-01, Linux, Node v24.9.0, MongoDB 8.0.32 (Docker).

### Backend: `npm test`

| File | Tests | Pass | Fail | Duration |
|---|---:|---:|---:|---:|
| `anchor.test.js` | 5 | 5 | 0 | 0.8 s |
| `api.test.js` | 22 | 22 | 0 | 7.4 s |
| `chain.test.js` | 10 | 10 | 0 | 0.1 s |
| `network.test.js` | 8 | 8 | 0 | 6.5 s |
| `proof.test.js` | 4 | 4 | 0 | 0.1 s |
| `reviews.test.js` | 8 | 8 | 0 | 2.4 s |
| **Total (files run in parallel)** | **57** | **57** | **0** | **7.3 s** |

Counts include the top-level suite entry for each integration file. Network
suite diagnostic: `converged at height 9; chain switches observed: 3`. Real
forks occurred and were resolved without losing any transaction. Across
repeated runs, 3–6 chain switches occurred per run, with the same outcome.

Extract (`node --test test/api.test.js test/network.test.js`):

```
▶ ThreatLedger node API
  ✔ public endpoints respond without a token
  ✔ registration validates input
  ✔ first user becomes admin and receives a JWT
  ✔ second user is not an admin
  ✔ duplicate email is rejected (case-insensitive)
  ✔ login checks the password
  ✔ private routes require a valid JWT
  ✔ invalid indicators are rejected
  ✔ defanged submission is refanged, signed and sealed into a block
  ✔ detail exposes verified on-chain provenance
  ✔ reporting organisation cannot vote on its own indicator
  ✔ lookup extracts and matches observables
  ✔ exports STIX 2.1 and CSV
  ✔ TLP:RED indicators stay private and never reach the chain
  ✔ bulk import accepts valid lines and reports rejected ones
  ✔ revocation: unknown → 404, origin → revoked on ledger
  ✔ stats summarise the ledger
  ✔ full chain verification passes on an untouched ledger
  ✔ TAMPER: editing a stored transaction is detected
  ✔ TAMPER: rewriting a block header breaks the hash link
  ✔ state is rebuilt from the chain after restart
✔ ThreatLedger node API
▶ ThreatLedger peer-to-peer network
  ✔ nodes discover each other and share genesis
  ✔ a block sealed on one node propagates to every peer
  ✔ votes from other organisations update trust everywhere
  ✔ independent reports of the same IOC corroborate instead of duplicating
  ✔ concurrent sealing forks resolve to one chain with no lost transactions
  ✔ an offline node catches up when it returns
  ✔ a node rejects a forged block pushed by a peer
✔ ThreatLedger peer-to-peer network
```

Without MongoDB (`TEST_MONGO_URI=mongodb://127.0.0.1:1`), both integration
suites report `skipped 2, fail 0`.

### Frontend: `npm test`

```
 Test Files  1 passed (1)
      Tests  22 passed (22)
   Duration  256ms
```

Lint (`oxlint`), typecheck (`tsc -b`) and production build pass.

### Tamper demo: `npm run demo:tamper -- --yes`

Captured against a temporary 3-node network:

```
[1] The node verifies its whole chain
  ✔ Chain intact: 3 blocks, 2 transactions, every hash, Merkle root and signature re-computed in 5 ms
  › Target: block #2 sealed by Northwind Bank SOC
  › Record: 198.51.100.23 reported by Northwind Bank SOC as Critical severity

[2] An attacker with database access rewrites history (Critical → Low)
  ! db.blocks.updateOne({ index: 2 }, { $set: { "…payload.severity": "Low" } })
  › No API call, no signature, no trace in the application logs.

[3] The node verifies its chain again
  ✖ Chain BROKEN at block #2: block 2: transaction e7b89dd4ea hash mismatch
  › Transaction e7b89dd4ea18d586… signature check: INVALID

[4] Every other organisation still holds the authentic record
  ✔ http://localhost:5406 (block by Northwind Bank SOC): severity Critical, chain valid
  ✔ http://localhost:5407 (block by Northwind Bank SOC): severity Critical, chain valid

[5] Restoring the original record
  ✔ Chain verifies again. Nothing was harmed.
```
