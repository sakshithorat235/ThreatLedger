# ThreatLedger Demo Script (≈ 12–15 minutes)

A step-by-step presentation that maps every project goal to something the
audience can see. Each step lists **Do** (what to click or run), **Say** (the
point to make) and **Expect** (what should appear).

## 0. Before the session (5 min, off-stage)

```bash
npm run setup          # once: installs root, backend, frontend and contract deps
npm run dev            # MongoDB + local Ethereum chain (anchor contract) + 3 nodes (5001-5003) + web UI on :5173
npm run seed           # in a second terminal: 3 organisations, 23 reports, votes,
                       # plus analyst sam@northwind.test with 3 submissions pending review
```

Open three browser windows (or profiles), one per organisation, all on
http://localhost:5173:

| Window | Node | Login (password `threatledger`) |
|---|---|---|
| Northwind Bank SOC | localhost:5001 | `priya@northwind.test` |
| Contoso CERT | localhost:5002 | `marcus@contoso-cert.test` |
| Fabrikam Health ISAC | localhost:5003 | `elena@fabrikam-isac.test` |

Keep a terminal visible for the tamper demo. Seeded accounts are each node's
first user, which makes them **admins**.

---

## 1. The problem (1 min)

**Say:** Threat intel lives in separate teams and tools. Sharing is slow,
nobody can tell who reported what, and the history can be edited quietly.
ThreatLedger gives organisations one shared record of threat intelligence that
every member can verify independently.

## 2. Secure registration and login: *goal: secure auth* (1 min)

**Do:** sign out in one window. On the sign-in screen point at the **node
picker** (each organisation has its own node, with live status and block
height). Switch to **Create account**, try a 5-character password, then log in
with a wrong password.

**Expect:** "Password must be at least 8 characters"; "Invalid email or
password" (the same message for unknown users, so no account enumeration).

**Say:** Passwords are bcrypt-hashed, sessions are 8-hour JWTs, login is
rate-limited, and accounts are local to each organisation's node.

## 3. Dashboard: *goal: display records and summaries* (1.5 min)

**Do:** Northwind window → **Overview**.

**Expect:** KPI tiles (shared, verified, critical, disputed, ledger height,
peers online), 14-day activity chart (hover a bar), severity and type
breakdowns, highest-trust threats, live ledger feed, contributor reputation.

**Say:** Every number here is derived from the ledger, not typed into a table.

## 4. Submitting a record with review: *goals: authorized submission + MongoDB* (2.5 min)

**Do (analyst):** sign in on Northwind as the seeded analyst
`sam@northwind.test` (password `threatledger`). Note the sidebar says
**My submissions** and the form says submissions are reviewed. Go to **Share intel** and paste the
defanged value `hxxp://invoice-portal[.]example/pay`. Point at the live type
detection ("Detected URL · refanged to …"). Pick *Phishing / High / TLP:GREEN*
and press **Submit for review**.

**Expect:** a "Sent for review" card. The submission goes to the **review queue**. It is not on the
ledger yet.

**Do (reviewer/admin):** in the Priya window the **Review queue** badge has
gone up. Open it (`#/reviews`), click **Adjust before approving** to show that
a reviewer can correct the severity/TLP, then **Approve & sign**. (Rejecting
requires a note, which is kept for the audit trail.)

**Expect:** within ~3 s a toast in the *other two* windows: "Block #N received
from Northwind Bank SOC". The indicator appears in **Indicators** on all three
nodes.

**Say:** Only approved records are signed with the organisation's private key
and sealed into a block. The block is replicated to every peer, which
re-verifies it before accepting it. Rejections are kept as an audit trail.

## 5. Trust through consensus (1.5 min)

**Do:** Contoso window → **Indicators** → open the new record → **Confirm**
with a comment. Fabrikam window → **Dispute**.

**Expect:** the trust score and status change on every node. Open
`198.51.100.23` to show a **Verified** record: two organisations reported it
and a third confirmed it.

**Say:** One organisation's claim is not enough. Corroboration raises trust,
disputes lower it, and both feed each organisation's reputation (**Network**
page).

## 6. Provenance and the ledger: *goal: blockchain component* (1.5 min)

**Do:** in the indicator drawer scroll to **On-chain provenance** (each
transaction shows *signature valid*), then click a **Block #** link → the
block drawer shows *Hash matches header ✓ · Merkle root ✓ · Validator
signature ✓*. Open **Ledger** → **Verify entire chain**.

**Expect:** "Chain is intact. Re-computed every hash, Merkle root and Ed25519
signature across N blocks…"

## 7. Tamper evidence, live (2 min) ★ highlight

**Do (terminal):**

```bash
npm run demo:tamper            # pauses between steps; add -- --yes to run straight through
```

**Expect:**
1. ✔ chain intact
2. an "attacker" edits a record's severity **directly in MongoDB**, bypassing
   the API
3. ✖ "Chain BROKEN at block #N: transaction … hash mismatch", signature check
   INVALID. While paused, show it in the UI: Ledger → *Verify entire chain*
   now fails and pinpoints the block
4. ✔ both peers still hold the original severity and a valid chain
5. the original is restored and the chain verifies again

**Say:** Even a database administrator cannot quietly rewrite history. The
edit is detected and pinpointed, and the other organisations' copies prove
what the record really said. Re-computing hashes doesn't help without the
reporting organisation's private key.

## 8. Integrity receipts (1 min)

**Do:** open an indicator. In its **On-chain provenance** timeline click
**Receipt** to download the proof file, then **Verify** (or open **Verify
proof** at `#/verify` and upload the file). Then press **Simulate tampering**.

**Expect:** "Verified independently in your browser" with every check passed
(signatures, Merkle inclusion, block hash, the chain of headers up to the tip),
then a red ✖ on the tampered copy.

**Say:** The proof is checked in the browser with Web Crypto. You don't have
to trust the server.

## 9. Public anchoring (optional, 1 min)

**Do:** **Network** page → **Public anchoring** card. It shows the contract,
this node's account, the latest anchored block and an integrity banner such as
"All N consortium anchors match this node's chain". As admin, press **Anchor
now**. In **Ledger**, anchored blocks carry an *anchored* chip. Open one and
press **Check on-chain** to read the contract live.

**Say:** Block hashes are periodically written to an Ethereum smart contract.
Even if every consortium member colluded to rewrite history, the public
anchors would expose it.

## 10. Decentralisation: offline catch-up (1.5 min)

**Do:** stop node 3 (Ctrl-C in its terminal, or `docker compose stop node3`).
Fabrikam's window shows *Reconnecting…* and the others toast "Fabrikam Health
ISAC is now offline". Approve or submit a new indicator on Northwind. Restart
node 3.

**Expect:** within one heartbeat (~8 s) node 3 downloads and re-verifies the
missing blocks. Its **Network** page shows peers *in sync*, and the new
indicator is visible there.

**Say:** There's no central server. Any node can go down, and when it returns
it catches up from its peers and re-verifies everything.

## 11. Interoperability and privacy (30 s)

**Do:** **Indicators → STIX 2.1** export. **IOC lookup → Load sample logs →
Check**. Mention TLP:RED: submitting with TLP:RED stores the record on the
local node only.

## 12. Evidence and wrap-up (30 s)

**Say / show:** `npm test` (backend: crypto and ledger units, API, multi-node
network, reviews, receipts, anchoring) and the frontend vitest suite, both run
in GitHub Actions CI on every push. Results are in [TESTING.md](TESTING.md);
the design is in [ARCHITECTURE.md](ARCHITECTURE.md).

| Project goal | Shown in step |
|---|---|
| Secure registration and login | 2 |
| Authorized users submit via dashboard | 4 |
| Persistent storage in MongoDB | 4, 7 |
| Display records and summaries | 3, 5 |
| JWT-protected private API | 2, 12 (tests) |
| Verifiable, tamper-evident blockchain record | 6, 7, 8, 9, 10 |
| Repeatable setup, tests, docs, demo | 0, 12 |

### If something goes wrong on stage

* **A node shows offline:** restart it. It catches up by itself.
* **The tamper demo can't log in:** run `npm run seed`, or pass
  `-- --email you@org --password …`.
* **Ctrl-C during the tamper demo:** the script restores the original record
  before exiting.
