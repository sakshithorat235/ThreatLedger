// Pure anchoring policy and integrity logic (no chain, no database), shared
// by the anchor service and its tests.

const LOCAL_CHAIN_ID = 31337;
// Well-known public mnemonic used by Anvil and Hardhat for dev accounts.
const DEV_MNEMONIC = 'test test test test test test test test test test test junk';

function toBytes32(hash) {
  if (!/^[0-9a-f]{64}$/i.test(hash || '')) throw new Error(`Not a 32-byte hex hash: ${hash}`);
  return `0x${hash.toLowerCase()}`;
}

function fromBytes32(b32) {
  return String(b32).replace(/^0x/, '').toLowerCase();
}

// Which block should be anchored now? The block `depth` behind the tip,
// unless something at or above that height is already anchored.
function pickAnchorTarget(tipIndex, depth, latestAnchoredHeight) {
  const height = tipIndex - Math.max(0, depth);
  if (height < 1) return null;
  if (latestAnchoredHeight !== null && latestAnchoredHeight !== undefined && latestAnchoredHeight >= height) return null;
  return height;
}

// A block is covered by the earliest confirmed anchor at or above its
// height: the anchored hash commits to it through the chain of prevHashes.
function coveringAnchor(anchors, index) {
  let best = null;
  for (const a of anchors) {
    if (a.status !== 'confirmed' || a.height < index) continue;
    if (!best || a.height < best.height) best = a;
  }
  return best;
}

// Compare confirmed public anchors with this node's chain.
//   matched   — the block at that height still has the anchored hash
//   mismatch  — a TRUSTED anchor (ours, or an allow-listed submitter) differs
//               from the local block: history was rewritten after anchoring
//   ignored   — an untrusted anchor that doesn't match. The contract is
//               permissionless, so other networks or attackers can anchor
//               arbitrary hashes; those must never raise an alarm.
//   ahead     — anchored height is beyond our chain (we're still syncing)
function checkIntegrity(anchors, localHashByHeight, localHeight, isTrusted = () => true) {
  const result = { status: 'unverified', checked: 0, matched: 0, ahead: 0, ignored: 0, mismatches: [] };
  for (const a of anchors) {
    if (a.status !== 'confirmed') continue;
    const local = localHashByHeight.get(a.height);
    const trusted = isTrusted(a);
    if (local === a.blockHash) {
      result.checked++;
      result.matched++;
    } else if (!trusted) {
      result.ignored++;
    } else if (a.height > localHeight) {
      result.ahead++;
    } else {
      result.checked++;
      result.mismatches.push({ height: a.height, anchoredHash: a.blockHash, localHash: local || null, txHash: a.txHash, submitter: a.submitter });
    }
  }
  if (result.mismatches.length) result.status = 'mismatch';
  else if (result.checked) result.status = 'ok';
  return result;
}

// Anchors whose hash equals this node's block at the same height. Only these
// can serve as proofs or count as "already anchored".
function matchingAnchors(anchors, localHashByHeight) {
  return anchors.filter((a) => a.status === 'confirmed' && localHashByHeight.get(a.height) === a.blockHash);
}

module.exports = { LOCAL_CHAIN_ID, DEV_MNEMONIC, toBytes32, fromBytes32, pickAnchorTarget, coveringAnchor, checkIntegrity, matchingAnchors };
