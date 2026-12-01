// Independent, in-browser verification of ThreatLedger integrity receipts.
//
// Uses only WebCrypto (SHA-256 and Ed25519) and re-implements the node's
// canonical JSON, so the result does not depend on trusting any server.

export const RECEIPT_FORMAT = 'threatledger-receipt/v1';

export interface ReceiptTx {
  id: string;
  type: string;
  payload: Record<string, unknown>;
  origin: { nodeId: string; nodeName: string; publicKey: string };
  author: { name?: string; userId?: string } | null;
  timestamp: number;
  signature: string;
}

export interface BlockHeader {
  index: number;
  timestamp: number;
  prevHash: string;
  merkleRoot: string;
  validator: { nodeId: string; name: string; publicKey: string } | null;
}

export interface AnchorProof {
  height: number;
  blockHash: string;
  txHash: string;
  chainId: number | string;
  contract: string;
  explorerUrl?: string;
}

export interface Receipt {
  format: string;
  issuedAt: number;
  issuedBy: { nodeId: string; name: string; url?: string };
  transaction: ReceiptTx;
  block: { header: BlockHeader; hash: string; signature: string | null; txIndex: number; txCount: number };
  merkleProof: { hash: string; position: 'left' | 'right' }[];
  confirmations: { header: BlockHeader; hash: string; signature: string | null }[];
  tip: { index: number; hash: string };
  anchor: AnchorProof | null;
}

export type StepStatus = 'pass' | 'fail' | 'warn' | 'skip';

export interface Step {
  id: string;
  title: string;
  proves: string;
  status: StepStatus;
  detail: string;
}

export interface VerificationResult {
  steps: Step[];
  verdict: 'verified' | 'partial' | 'failed';
}

// ---------------------------------------------------------------------------
// Primitives (must match backend/lib/crypto.js exactly)
// ---------------------------------------------------------------------------

export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value === undefined ? null : value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
}

const encoder = new TextEncoder();

export async function sha256(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem: string) {
  return base64ToBytes(pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, ''));
}

export class UnsupportedError extends Error {}

const keyCache = new Map<string, Promise<CryptoKey>>();

function importEd25519(pem: string) {
  let p = keyCache.get(pem);
  if (!p) {
    p = crypto.subtle.importKey('spki', pemToDer(pem), { name: 'Ed25519' }, false, ['verify']).catch((err: Error) => {
      keyCache.delete(pem);
      if (err.name === 'NotSupportedError' || /not supported|unrecognized|algorithm/i.test(err.message)) {
        throw new UnsupportedError('Ed25519 is not supported by this browser');
      }
      throw err;
    });
    keyCache.set(pem, p);
  }
  return p;
}

// Returns true/false, or throws UnsupportedError when the browser lacks Ed25519.
export async function verifyEd25519(message: string, signatureB64: string | null, publicKeyPem: string): Promise<boolean> {
  if (!signatureB64 || !publicKeyPem) return false;
  const key = await importEd25519(publicKeyPem);
  try {
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, base64ToBytes(signatureB64), encoder.encode(message));
  } catch {
    return false;
  }
}

export async function fingerprint(publicKeyPem: string) {
  return (await sha256(publicKeyPem.trim())).slice(0, 16);
}

const txBody = (tx: ReceiptTx) => ({
  type: tx.type,
  payload: tx.payload,
  origin: tx.origin,
  author: tx.author,
  timestamp: tx.timestamp,
});

const headerOf = (h: BlockHeader) => ({
  index: h.index,
  timestamp: h.timestamp,
  prevHash: h.prevHash,
  merkleRoot: h.merkleRoot,
  validator: h.validator,
});

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

export function parseReceipt(input: unknown): Receipt {
  let value = input;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      throw new Error('This is not valid JSON.');
    }
  }
  // Accept the raw API envelope too: { success, data: receipt }.
  if (value && typeof value === 'object' && 'data' in value && !('format' in value)) value = (value as { data: unknown }).data;
  const r = value as Receipt;
  if (!r || typeof r !== 'object' || !r.transaction || !r.block?.header || !Array.isArray(r.merkleProof)) {
    throw new Error('This does not look like a ThreatLedger integrity receipt.');
  }
  if (!Array.isArray(r.confirmations)) r.confirmations = [];
  return r;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

const short = (h: string | null | undefined, n = 16) => (h ? (h.length > n ? `${h.slice(0, n)}…` : h) : '—');

async function sigStep(id: string, title: string, proves: string, message: string, sig: string | null, pem: string | undefined, passDetail: string): Promise<Step> {
  if (!pem) return { id, title, proves, status: 'fail', detail: 'No public key in the receipt.' };
  try {
    const ok = await verifyEd25519(message, sig, pem);
    return { id, title, proves, status: ok ? 'pass' : 'fail', detail: ok ? passDetail : 'Signature does not match the signed data and public key.' };
  } catch (err) {
    if (err instanceof UnsupportedError) {
      return { id, title, proves, status: 'warn', detail: 'This browser cannot check Ed25519 signatures. Use a current Chrome, Firefox or Safari.' };
    }
    return { id, title, proves, status: 'fail', detail: `Could not read the public key: ${(err as Error).message}` };
  }
}

export async function verifyReceipt(receipt: Receipt): Promise<VerificationResult> {
  const steps: Step[] = [];
  const tx = receipt.transaction;
  const hdr = receipt.block.header;

  steps.push({
    id: 'format',
    title: 'Receipt format',
    proves: 'The file is a ThreatLedger receipt this verifier understands.',
    status: receipt.format === RECEIPT_FORMAT ? 'pass' : 'warn',
    detail: receipt.format === RECEIPT_FORMAT ? RECEIPT_FORMAT : `Unknown format "${receipt.format}". Checks continue anyway.`,
  });

  // 1. Transaction content hash
  const computedTxId = await sha256(canonical(txBody(tx)));
  steps.push({
    id: 'tx-hash',
    title: 'Transaction content is unaltered',
    proves: 'Hashing the report body reproduces its transaction ID, so no field (value, severity, author…) was changed.',
    status: computedTxId === tx.id ? 'pass' : 'fail',
    detail: computedTxId === tx.id ? `SHA-256 = ${short(tx.id, 24)}` : `Expected ${short(tx.id)}, computed ${short(computedTxId)}`,
  });

  // 2. Origin identity
  const originFp = tx.origin?.publicKey ? await fingerprint(tx.origin.publicKey) : '';
  steps.push({
    id: 'tx-origin',
    title: 'Origin identity matches its key',
    proves: "The reporting organisation's node ID is derived from its public key, so it cannot be claimed by another node.",
    status: originFp && originFp === tx.origin.nodeId ? 'pass' : 'fail',
    detail: originFp === tx.origin?.nodeId ? `${tx.origin.nodeName} = ${tx.origin.nodeId}` : `Key fingerprint ${originFp || '—'} ≠ node ID ${tx.origin?.nodeId}`,
  });

  // 3. Transaction signature
  steps.push(
    await sigStep(
      'tx-sig',
      'Signed by the reporting organisation',
      "Only the holder of the organisation's Ed25519 private key could have produced this signature.",
      tx.id,
      tx.signature,
      tx.origin?.publicKey,
      `Ed25519 signature valid for ${tx.origin?.nodeName}`,
    ),
  );

  // 4. Merkle inclusion
  let acc = tx.id;
  let merkleOk = true;
  for (const step of receipt.merkleProof) {
    if (step.position === 'left') acc = await sha256(step.hash + acc);
    else if (step.position === 'right') acc = await sha256(acc + step.hash);
    else merkleOk = false;
  }
  merkleOk = merkleOk && acc === hdr.merkleRoot;
  steps.push({
    id: 'merkle',
    title: 'Included in the block',
    proves: "The Merkle path from this transaction reproduces the block's Merkle root, proving inclusion without revealing other transactions.",
    status: merkleOk ? 'pass' : 'fail',
    detail: merkleOk
      ? `${receipt.merkleProof.length}-step path → root ${short(hdr.merkleRoot)} (tx ${receipt.block.txIndex + 1} of ${receipt.block.txCount})`
      : `Path computes ${short(acc)}, block root is ${short(hdr.merkleRoot)}`,
  });

  // 5. Block hash
  const computedBlockHash = await sha256(canonical(headerOf(hdr)));
  steps.push({
    id: 'block-hash',
    title: 'Block header is unaltered',
    proves: 'Hashing the block header (index, time, previous hash, Merkle root, validator) reproduces the block hash.',
    status: computedBlockHash === receipt.block.hash ? 'pass' : 'fail',
    detail: computedBlockHash === receipt.block.hash ? `Block #${hdr.index} = ${short(receipt.block.hash, 24)}` : `Expected ${short(receipt.block.hash)}, computed ${short(computedBlockHash)}`,
  });

  // 6. Validator identity + signature
  const v = hdr.validator;
  const vFp = v?.publicKey ? await fingerprint(v.publicKey) : '';
  const vOk = Boolean(v && vFp === v.nodeId && v.nodeId === tx.origin?.nodeId);
  steps.push({
    id: 'validator',
    title: 'Sealed by the reporting organisation',
    proves: "Each organisation seals only its own reports. The block validator's key matches its node ID and the report's origin.",
    status: vOk ? 'pass' : 'fail',
    detail: !v ? 'Block has no validator.' : vOk ? `${v.name} (${v.nodeId})` : vFp !== v.nodeId ? 'Validator key does not match its node ID.' : 'Validator is not the origin of this transaction.',
  });
  steps.push(
    await sigStep(
      'block-sig',
      'Block signature valid',
      'The validator signed the block hash, binding the header (and so the Merkle root) to its identity.',
      receipt.block.hash,
      receipt.block.signature,
      v?.publicKey,
      `Ed25519 signature valid for ${v?.name}`,
    ),
  );

  // 7. Confirmations chain
  let prev = receipt.block.hash;
  let prevIndex = hdr.index;
  let chainProblem = '';
  let sigUnsupported = false;
  for (const c of receipt.confirmations) {
    if (c.header.index !== prevIndex + 1) {
      chainProblem = `Block #${c.header.index} does not follow #${prevIndex}`;
      break;
    }
    if (c.header.prevHash !== prev) {
      chainProblem = `Block #${c.header.index} does not link to #${prevIndex}`;
      break;
    }
    if ((await sha256(canonical(headerOf(c.header)))) !== c.hash) {
      chainProblem = `Block #${c.header.index} header hash mismatch`;
      break;
    }
    try {
      if (!(await verifyEd25519(c.hash, c.signature, c.header.validator?.publicKey || ''))) {
        chainProblem = `Block #${c.header.index} has an invalid signature`;
        break;
      }
    } catch (err) {
      if (err instanceof UnsupportedError) sigUnsupported = true;
      else {
        chainProblem = `Block #${c.header.index}: ${(err as Error).message}`;
        break;
      }
    }
    prev = c.hash;
    prevIndex = c.header.index;
  }
  if (!chainProblem && (prev !== receipt.tip.hash || prevIndex !== receipt.tip.index)) {
    chainProblem = `Chain ends at #${prevIndex} but the receipt's tip is #${receipt.tip.index}`;
  }
  const buried = receipt.confirmations.length;
  steps.push({
    id: 'chain',
    title: 'Buried under the rest of the chain',
    proves: 'Every later block links to the previous hash and is signed, so rewriting this block would mean re-signing everything after it.',
    status: chainProblem ? 'fail' : sigUnsupported ? 'warn' : 'pass',
    detail: chainProblem || `${buried} later ${buried === 1 ? 'block links' : 'blocks link'} to it, up to tip #${receipt.tip.index} ${short(receipt.tip.hash)}`,
  });

  // 8. Public anchoring
  const a = receipt.anchor;
  if (!a) {
    steps.push({
      id: 'anchor',
      title: 'Public blockchain anchor',
      proves: 'An anchor on a public chain stops even colluding consortium members from rewriting history.',
      status: 'skip',
      detail: 'Not anchored yet. The ledger checks above still hold.',
    });
  } else {
    const known = [{ index: hdr.index, hash: receipt.block.hash }, ...receipt.confirmations.map((c) => ({ index: c.header.index, hash: c.hash }))];
    const match = known.find((k) => k.index === a.height);
    const ok = Boolean(match && match.hash === a.blockHash);
    steps.push({
      id: 'anchor',
      title: 'Public blockchain anchor',
      proves: "The node recorded a hash of this chain on a public blockchain. Confirm the transaction in a block explorer for trust-free proof.",
      status: ok ? 'pass' : 'warn',
      detail: ok
        ? `Block #${a.height} anchored in tx ${short(a.txHash)} (chain ${a.chainId}, contract ${short(a.contract, 12)}). Checked by the issuing node.`
        : `Anchor refers to block #${a.height}, which is outside this receipt's chain or has a different hash.`,
    });
  }

  const hasFail = steps.some((s) => s.status === 'fail');
  const hasWarn = steps.some((s) => s.status === 'warn');
  return { steps, verdict: hasFail ? 'failed' : hasWarn ? 'partial' : 'verified' };
}

// ---------------------------------------------------------------------------
// Tamper simulations (for demonstration)
// ---------------------------------------------------------------------------

export const TAMPER_SCENARIOS: { id: string; label: string; apply: (r: Receipt) => void }[] = [
  {
    id: 'payload',
    label: 'Change the report (severity / verdict)',
    apply: (r) => {
      const p = r.transaction.payload;
      if (typeof p.severity === 'string') p.severity = p.severity === 'Low' ? 'Critical' : 'Low';
      else if (typeof p.verdict === 'string') p.verdict = p.verdict === 'confirm' ? 'dispute' : 'confirm';
      else p.reason = `${String(p.reason ?? '')} (edited)`;
    },
  },
  {
    id: 'author',
    label: 'Claim it came from another organisation',
    apply: (r) => {
      r.transaction.origin = { ...r.transaction.origin, nodeName: 'Forged Org' };
    },
  },
  {
    id: 'timestamp',
    label: 'Backdate the block',
    apply: (r) => {
      r.block.header.timestamp -= 86_400_000;
    },
  },
  {
    id: 'merkle',
    label: 'Forge the Merkle path',
    apply: (r) => {
      if (r.merkleProof.length) r.merkleProof[0] = { ...r.merkleProof[0], hash: r.merkleProof[0].hash.replace(/^./, (c) => (c === '0' ? '1' : '0')) };
      else r.merkleProof.push({ hash: r.transaction.id, position: 'right' });
    },
  },
];

export function tamper(receipt: Receipt, scenarioId: string): Receipt {
  const copy = structuredClone(receipt);
  TAMPER_SCENARIOS.find((s) => s.id === scenarioId)?.apply(copy);
  return copy;
}
