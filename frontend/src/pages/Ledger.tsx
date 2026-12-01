import { useState } from 'react';
import { api } from '../api';
import { navigate, useApi, useTicker } from '../hooks';
import type { BlockDetail, BlockSummary, Tx } from '../types';
import { Card, Check, Drawer, Empty, ErrorNote, Hash, Icon, PageHeader, Pager, Spinner } from '../components/ui';
import { dateTime, fmt, timeAgo } from '../lib';
import { AnchoredChip, BlockAnchorSection } from '../components/Anchoring';
import { anchoredHeight, useAnchorOverview } from '../components/anchoring-data';

const TX_LABEL: Record<string, string> = {
  INDICATOR_SUBMIT: 'Submit',
  INDICATOR_SUBMIT_SEALED: 'Submit (encrypted)',
  INDICATOR_VOTE: 'Vote',
  INDICATOR_REVOKE: 'Revoke',
};

interface VerifyResult {
  valid: boolean;
  height: number;
  transactions?: number;
  durationMs: number;
  reason?: string;
  at?: number;
}

export default function Ledger({ param }: { param?: string }) {
  const [page, setPage] = useState(1);
  const { data, error, loading } = useApi<{ data: BlockSummary[]; total: number; page: number; pages: number }>(`/ledger/blocks?page=${page}&limit=15`);
  const pending = useApi<{ data: Tx[] }>('/ledger/pending');
  const anchors = useAnchorOverview(1);
  const anchoredTo = anchoredHeight(anchors.data?.data);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const open = param !== undefined && /^\d+$/.test(param) ? Number(param) : null;
  useTicker();

  async function runVerify() {
    setVerifying(true);
    try {
      const res = await api.get<{ data: VerifyResult }>('/ledger/verify');
      setVerify(res.data);
    } catch (err) {
      setVerify({ valid: false, height: 0, durationMs: 0, reason: (err as Error).message });
    } finally {
      setVerifying(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Ledger explorer"
        subtitle="This node's copy of the shared chain. Every block links to the hash of the one before it."
        actions={
          <button type="button" className="btn btn-primary" onClick={runVerify} disabled={verifying}>
            <Icon name="shield" size={16} /> {verifying ? 'Verifying…' : 'Verify entire chain'}
          </button>
        }
      />

      {verify && (
        <div className={`note ${verify.valid ? 'note-good' : 'note-error'}`} role="status">
          <Icon name={verify.valid ? 'check' : 'alert'} size={16} />
          {verify.valid ? (
            <span>
              Chain is intact. Re-computed every hash, Merkle root and Ed25519 signature across <strong>{fmt(verify.height + 1)}</strong> blocks
              and <strong>{fmt(verify.transactions || 0)}</strong> transactions in {verify.durationMs} ms.
            </span>
          ) : (
            <span>
              Verification failed{verify.at !== undefined ? ` at block #${verify.at}` : ''}: {verify.reason}
            </span>
          )}
        </div>
      )}

      {pending.data && pending.data.data.length > 0 && (
        <Card title="Mempool" subtitle="Signed by this node, waiting to be sealed into the next block">
          <ul className="tx-list">
            {pending.data.data.map((tx) => (
              <TxRow key={tx.id} tx={tx} pending />
            ))}
          </ul>
        </Card>
      )}

      {error && <ErrorNote message={error} />}
      {!data && loading ? (
        <Spinner />
      ) : data && data.data.length ? (
        <>
          <ol className="chain">
            {data.data.map((b) => (
              <li key={b.hash}>
                <div
                  role="button"
                  tabIndex={0}
                  className={`block ${b.index === 0 ? 'block-genesis' : ''}`}
                  onClick={() => navigate('ledger', b.index)}
                  onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), navigate('ledger', b.index))}
                >
                  <div className="block-index">
                    <span className="muted small">Block</span>
                    <strong>#{b.index}</strong>
                  </div>
                  <div className="block-main">
                    <div className="block-row">
                      <span className="muted small">hash</span> <Hash value={b.hash} n={20} label="Block hash" />
                    </div>
                    <div className="block-row">
                      <span className="muted small">prev</span> <Hash value={b.prevHash} n={20} label="Previous hash" />
                    </div>
                  </div>
                  <div className="block-meta">
                    <strong>{b.validator?.name || 'Genesis'}</strong>
                    <span className="small muted">
                      {b.index === 0 ? 'Network origin' : `${b.txCount} tx · ${timeAgo(b.timestamp)}`}
                    </span>
                    <span className="tx-types">
                      {anchoredTo !== null && b.index > 0 && b.index <= anchoredTo && <AnchoredChip />}
                      {Object.entries(
                        b.txTypes.reduce<Record<string, number>>((acc, t) => ({ ...acc, [t]: (acc[t] || 0) + 1 }), {}),
                      ).map(([t, n]) => (
                        <span key={t} className={`chip chip-${t.toLowerCase()}`}>
                          {n} {TX_LABEL[t] || t}
                        </span>
                      ))}
                    </span>
                  </div>
                </div>
              </li>
            ))}
          </ol>
          <Pager page={data.page} pages={data.pages} onPage={setPage} />
        </>
      ) : (
        <Empty icon="blocks" title="No blocks yet" />
      )}

      <Drawer open={open !== null} onClose={() => navigate('ledger')} label="Block details">
        {open !== null && <BlockPanel index={open} />}
      </Drawer>
    </>
  );
}

function TxRow({ tx, pending = false }: { tx: Tx; pending?: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const p = tx.payload as Record<string, string>;
  const recipients = (tx.payload as { recipients?: unknown[] }).recipients;
  const summary =
    tx.type === 'INDICATOR_SUBMIT'
      ? p.value
      : tx.type === 'INDICATOR_SUBMIT_SEALED'
        ? `🔒 encrypted for ${(recipients?.length || 1) - 1} org(s)`
        : tx.type === 'INDICATOR_VOTE' ? `${p.verdict} · ${String(p.key).slice(0, 12)}…` : `revoke · ${String(p.key).slice(0, 12)}…`;
  return (
    <li className="tx">
      <button type="button" className="tx-head" onClick={() => setExpanded((e) => !e)} aria-expanded={expanded}>
        <span className={`chip chip-${tx.type.toLowerCase()}`}>{TX_LABEL[tx.type] || tx.type}</span>
        <span className="mono ioc tx-summary">{summary}</span>
        <span className="small muted nowrap">
          {tx.origin.nodeName} · {tx.author?.name}
        </span>
        {tx.signatureValid ? (
          <span className="check check-ok small" title="Ed25519 signature verified">
            <Icon name="check" size={12} /> signed
          </span>
        ) : (
          <span className="check check-bad small">
            <Icon name="x" size={12} /> invalid
          </span>
        )}
      </button>
      {expanded && (
        <div className="tx-body">
          <dl className="kv">
            <dt>Transaction ID</dt>
            <dd>
              <Hash value={tx.id} n={32} />
            </dd>
            <dt>Signed by node</dt>
            <dd className="mono">{tx.origin.nodeId}</dd>
            <dt>Timestamp</dt>
            <dd>{dateTime(tx.timestamp)}</dd>
            <dt>Signature</dt>
            <dd>
              <Hash value={tx.signature} n={32} />
            </dd>
          </dl>
          <pre className="json">{JSON.stringify(tx.payload, null, 2)}</pre>
          {pending ? (
            <p className="small muted">Inclusion proofs become available once this transaction is sealed into a block.</p>
          ) : (
            <div className="btn-row">
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('verify', tx.id)} title="Verify this transaction independently in your browser">
                <Icon name="shield" size={13} /> Verify inclusion proof
              </button>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function BlockPanel({ index }: { index: number }) {
  const { data, error, loading } = useApi<BlockDetail>(`/ledger/blocks/${index}`, { live: false });
  if (!data) return loading ? <Spinner /> : <ErrorNote message={error || 'Not found'} />;
  const b = data.data;
  return (
    <div className="panel">
      <div className="panel-head">
        <span className="muted small">{data.isTip ? 'Latest block' : 'Block'}</span>
        <h2 className="block-title">#{b.index}</h2>
        <p className="muted">
          {b.validator ? (
            <>
              Sealed by <strong>{b.validator.name}</strong> · {dateTime(b.timestamp)}
            </>
          ) : (
            'Genesis block, shared by every node in the network'
          )}
        </p>
      </div>

      <div className="checks">
        <Check ok={data.checks.hashValid} label="Hash matches header" />
        <Check ok={data.checks.merkleValid} label="Merkle root matches transactions" />
        <Check ok={data.checks.signatureValid} label="Validator signature valid" />
      </div>

      <dl className="kv">
        <dt>Hash</dt>
        <dd>
          <Hash value={b.hash} n={40} />
        </dd>
        <dt>Previous hash</dt>
        <dd>
          {b.index > 0 ? (
            <button type="button" className="link mono" onClick={() => navigate('ledger', b.index - 1)}>
              {b.prevHash.slice(0, 40)}…
            </button>
          ) : (
            <span className="mono">{b.prevHash.slice(0, 40)}…</span>
          )}
        </dd>
        <dt>Merkle root</dt>
        <dd>
          <Hash value={b.merkleRoot} n={40} />
        </dd>
        {b.validator && (
          <>
            <dt>Validator node</dt>
            <dd className="mono">{b.validator.nodeId}</dd>
            <dt>Signature</dt>
            <dd>
              <Hash value={b.signature} n={40} />
            </dd>
          </>
        )}
      </dl>

      <BlockAnchorSection index={b.index} />

      <section className="panel-section">
        <h3>
          {b.transactions.length} {b.transactions.length === 1 ? 'transaction' : 'transactions'}
        </h3>
        {b.transactions.length ? (
          <ul className="tx-list">
            {b.transactions.map((tx) => (
              <TxRow key={tx.id} tx={tx} />
            ))}
          </ul>
        ) : (
          <p className="muted small">The genesis block carries no transactions.</p>
        )}
      </section>

      <div className="btn-row">
        {b.index > 0 && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('ledger', b.index - 1)}>
            <Icon name="chevronLeft" size={14} /> Previous block
          </button>
        )}
        {!data.isTip && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('ledger', b.index + 1)}>
            Next block <Icon name="chevronRight" size={14} />
          </button>
        )}
      </div>
    </div>
  );
}
