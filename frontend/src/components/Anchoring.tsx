// Public Ethereum anchoring UI: shows which ledger blocks are committed to
// the ThreatLedgerAnchor contract and lets users check them live on-chain.

import { useState } from 'react';
import { api } from '../api';
import { useApi, useToast } from '../hooks';
import { useAnchorOverview, type AnchorRecord, type AnchorStatus, type OnChainCheck } from './anchoring-data';
import { timeAgo } from '../lib';
import { Card, Check, Hash, Icon } from './ui';

const chainName = (id?: number | null) => (id === 31337 ? 'Local dev chain (31337)' : id === 11155111 ? 'Sepolia' : id === 1 ? 'Ethereum mainnet' : id ? `Chain ${id}` : '—');

function TxLink({ hash, explorerUrl }: { hash: string | null; explorerUrl?: string | null }) {
  if (!hash) return <span className="muted">—</span>;
  if (!explorerUrl) return <Hash value={hash} n={18} label="Chain transaction" />;
  return (
    <a className="mono" href={`${explorerUrl}/tx/${hash}`} target="_blank" rel="noreferrer">
      {hash.slice(0, 18)}… <Icon name="link" size={12} />
    </a>
  );
}

export function AnchoredChip() {
  return (
    <span className="chip" style={{ color: 'var(--good-text)' }} title="Committed to the public anchoring contract">
      <Icon name="link" size={11} /> anchored
    </span>
  );
}

function OnChainResult({ result }: { result: OnChainCheck }) {
  if (!result.onChain.exists) {
    return (
      <div className="note note-warn">
        <Icon name="alert" size={16} /> This exact hash is not in the contract.
      </div>
    );
  }
  return (
    <div className={`note ${result.match ? 'note-good' : 'note-error'}`} role="status">
      <Icon name={result.match ? 'check' : 'alert'} size={16} />
      {result.match ? (
        <span>
          Read live from contract: block #{result.onChain.height} was anchored {timeAgo(result.onChain.timestamp)} and still matches this node's chain.
        </span>
      ) : (
        <span>
          Mismatch: the contract holds a different hash for block #{result.onChain.height} than this node now has
          {result.local ? <> (<span className="mono">{result.local.hash.slice(0, 12)}…</span>)</> : null}. History was rewritten after anchoring.
        </span>
      )}
    </div>
  );
}

/** Block drawer section: the anchor that commits to this block, plus a live on-chain check. */
export function BlockAnchorSection({ index }: { index: number }) {
  const { data } = useApi<{ data: { enabled: boolean; anchor: (AnchorRecord & { matchesLocal: boolean }) | null; status: AnchorStatus } }>(
    `/anchors/block/${index}`,
  );
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<OnChainCheck | null>(null);
  const toast = useToast();
  if (!data || index === 0) return null;
  const { enabled, anchor, status } = data.data;

  async function check(hash: string) {
    setChecking(true);
    try {
      setResult((await api.get<{ data: OnChainCheck }>(`/anchors/verify/${hash}`)).data);
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setChecking(false);
    }
  }

  return (
    <section className="panel-section">
      <h3>Public anchor</h3>
      {!enabled ? (
        <p className="small muted">Public anchoring is disabled on this node.</p>
      ) : !anchor ? (
        <p className="small muted">
          Not anchored yet. Nodes anchor a recent block every {Math.round((status.intervalMs || 0) / 1000)}s, so this block will be covered by the next
          anchor.
        </p>
      ) : (
        <>
          <p className="small muted">
            {anchor.height === index ? 'This block is' : `Committed through block #${anchor.height}, whose hash chains back to this block. It was`} anchored on{' '}
            <strong>{chainName(anchor.chainId)}</strong> {timeAgo(anchor.anchoredAt)}.
          </p>
          <dl className="kv">
            <dt>Anchored block</dt>
            <dd>
              #{anchor.height} · <Hash value={anchor.blockHash} n={16} label="Anchored block hash" />
            </dd>
            <dt>Chain tx</dt>
            <dd>
              <TxLink hash={anchor.txHash} explorerUrl={status.explorerUrl} />
            </dd>
            <dt>Contract</dt>
            <dd>
              <Hash value={anchor.contract} n={18} label="Contract" />
            </dd>
            <dt>Submitted by</dt>
            <dd>
              {anchor.submitterName && <strong>{anchor.submitterName} </strong>}
              <Hash value={anchor.submitter} n={14} label="Submitter account" /> {anchor.own && <span className="chip chip-you">this node</span>}
            </dd>
          </dl>
          <Check ok={anchor.matchesLocal} label={anchor.matchesLocal ? 'Anchored hash matches this node' : 'Anchored hash differs from this node'} />
          <div className="btn-row">
            <button type="button" className="btn btn-ghost btn-sm" disabled={checking} onClick={() => check(anchor.blockHash)}>
              <Icon name="refresh" size={13} /> {checking ? 'Reading contract…' : 'Check on-chain'}
            </button>
          </div>
          {result && <OnChainResult result={result} />}
        </>
      )}
    </section>
  );
}

/** Network page card: anchoring status, integrity and recent anchors. */
export function AnchoringCard({ isAdmin }: { isAdmin: boolean }) {
  const { data, reload } = useAnchorOverview();
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const o = data?.data;

  async function anchorNow() {
    setBusy(true);
    try {
      const res = await api.post<{ message: string }>('/anchors/now');
      toast(res.message, 'success');
      reload();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  if (!o) return null;
  const s = o.status;

  return (
    <Card
      title="Public anchoring"
      subtitle="Block hashes are written to an append-only smart contract, so history can't be rewritten unnoticed, even if every node colluded."
      actions={
        s.enabled && isAdmin ? (
          <button type="button" className="btn btn-ghost btn-sm" disabled={busy} onClick={anchorNow}>
            <Icon name="link" size={14} /> {busy ? 'Anchoring…' : 'Anchor now'}
          </button>
        ) : undefined
      }
    >
      {!s.enabled ? (
        <div className="note note-info">
          <Icon name="link" size={16} /> Anchoring is disabled on this node. Set <span className="mono">ANCHOR_RPC_URL</span> (and run{' '}
          <span className="mono">npm run chain</span> for a local chain) to enable it.
        </div>
      ) : (
        <>
          {s.lastError && (
            <div className="note note-warn">
              <Icon name="alert" size={16} /> {s.lastError}
            </div>
          )}
          {o.integrity.status === 'mismatch' ? (
            <div className="note note-error" role="alert">
              <Icon name="alert" size={16} />
              <span>
                Integrity failure: {o.integrity.mismatches.length} anchored {o.integrity.mismatches.length === 1 ? 'block no longer matches' : 'blocks no longer match'} this
                node's chain (block {o.integrity.mismatches.map((m) => `#${m.height}`).join(', ')}). History was rewritten after anchoring.
              </span>
            </div>
          ) : o.integrity.status === 'ok' ? (
            <div className="note note-good">
              <Icon name="check" size={16} />
              <span>
                All {o.integrity.checked} consortium anchors match this node's chain
                {o.integrity.ahead ? `; ${o.integrity.ahead} are ahead of it while syncing` : ''}
                {o.integrity.ignored ? ` (${o.integrity.ignored} foreign anchors ignored)` : ''}.
              </span>
            </div>
          ) : null}
          <dl className="kv">
            <dt>Status</dt>
            <dd>
              <span className="status-line">
                <span className={`dot ${s.connected ? 'dot-online' : 'dot-offline'}`} /> {s.connected ? 'Connected' : 'Disconnected'}
              </span>
            </dd>
            <dt>Network</dt>
            <dd>{chainName(s.chainId)}</dd>
            <dt>Contract</dt>
            <dd>
              <Hash value={s.contract} n={24} label="Contract" />
            </dd>
            <dt>Node account</dt>
            <dd>
              <Hash value={s.account} n={24} label="Account" />
              {s.balance && <span className="muted small"> · {Number(s.balance).toFixed(4)} ETH</span>}
            </dd>
            <dt>Policy</dt>
            <dd>
              Every {Math.round((s.intervalMs || 0) / 1000)}s, the block {s.depth} behind the tip
            </dd>
            <dt>Latest anchor</dt>
            <dd>{o.latest ? `Block #${o.latest.height} · ${timeAgo(o.latest.anchoredAt)}` : 'None yet'}</dd>
          </dl>
          {o.anchors.length > 0 && (
            <div className="table-wrap" style={{ marginTop: 14 }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Block</th>
                    <th>Chain tx</th>
                    <th>Submitted by</th>
                    <th>Status</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {o.anchors.map((a) => (
                    <tr key={a.blockHash}>
                      <td className="mono">#{a.height}</td>
                      <td>
                        <TxLink hash={a.txHash} explorerUrl={s.explorerUrl} />
                      </td>
                      <td>
                        {a.submitterName ? <span title={a.submitter || ''}>{a.submitterName}</span> : <Hash value={a.submitter} n={12} label="Submitter" />}{' '}
                        {a.own && <span className="chip chip-you">you</span>}
                      </td>
                      <td>
                        {a.matchesLocal === false && !a.own ? (
                          <span className="muted" title="This hash isn't on this node's chain (another network, or not consortium data). Ignored.">
                            foreign
                          </span>
                        ) : (
                          a.status
                        )}
                      </td>
                      <td className="muted">{timeAgo(a.anchoredAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
