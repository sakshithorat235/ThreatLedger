import { useEffect, useState } from 'react';
import { api, qs } from '../api';
import { navigate, useApi, useTicker, useToast } from '../hooks';
import type { IndicatorDetail, IndicatorList, Verdict } from '../types';
import {
  Card,
  Drawer,
  Empty,
  ErrorNote,
  Hash,
  Icon,
  PageHeader,
  Pager,
  ScoreBar,
  SeverityBadge,
  Spinner,
  StatusBadge,
  TlpBadge,
  TypeChip,
} from '../components/ui';
import { IOC_LABELS, THREAT_TYPES, copy, dateTime, middleTruncate, threatLabel, timeAgo, timeUntil } from '../lib';

interface Filters {
  q: string;
  severity: string;
  status: string;
  type: string;
  threatType: string;
  tlp: string;
  scope: string;
  sort: string;
}

const EMPTY: Filters = { q: '', severity: '', status: '', type: '', threatType: '', tlp: '', scope: '', sort: 'recent' };

function filtersFromParam(param?: string): Filters {
  if (!param || !param.includes('=')) return EMPTY;
  const p = new URLSearchParams(param);
  return { ...EMPTY, ...Object.fromEntries(p.entries()) };
}

export default function Indicators({ param }: { param?: string }) {
  const [filters, setFilters] = useState<Filters>(() => filtersFromParam(param));
  const [search, setSearch] = useState(filters.q);
  const [page, setPage] = useState(1);
  const openKey = param && /^[a-f0-9]{64}$/.test(param) ? param : null;
  const toast = useToast();
  useTicker();

  // Apply filters linked from elsewhere (e.g. #/indicators/severity=Critical).
  const [prevParam, setPrevParam] = useState(param);
  if (param !== prevParam) {
    setPrevParam(param);
    if (param?.includes('=')) {
      const f = filtersFromParam(param);
      setFilters(f);
      setSearch(f.q);
      setPage(1);
    }
  }

  // Debounce free-text search.
  useEffect(() => {
    const id = setTimeout(() => {
      setFilters((f) => (f.q === search ? f : { ...f, q: search }));
      setPage(1);
    }, 250);
    return () => clearTimeout(id);
  }, [search]);

  const { data, error, loading } = useApi<IndicatorList>(`/indicators${qs({ ...filters, page, limit: 20 })}`);
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => {
    setFilters((f) => ({ ...f, [k]: e.target.value }));
    setPage(1);
  };
  const active = Object.entries(filters).filter(([k, v]) => v && k !== 'sort').length;

  async function exportAs(format: 'stix' | 'csv') {
    try {
      const { q, severity, type, threatType, tlp, status } = filters;
      await api.download(
        `/indicators/export${qs({ format, q, severity, type, threatType, tlp, status })}`,
        `threatledger-${new Date().toISOString().slice(0, 10)}.${format === 'csv' ? 'csv' : 'stix.json'}`,
      );
    } catch (err) {
      toast((err as Error).message, 'error');
    }
  }

  return (
    <>
      <PageHeader
        title="Threat indicators"
        subtitle="Every indicator shared on the ledger, with its trust score and who stands behind it."
        actions={
          <>
            <button type="button" className="btn btn-ghost" onClick={() => exportAs('stix')} title="Export as a STIX 2.1 bundle">
              <Icon name="download" size={16} /> STIX 2.1
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => exportAs('csv')}>
              <Icon name="download" size={16} /> CSV
            </button>
            <button type="button" className="btn btn-primary" onClick={() => navigate('submit')}>
              <Icon name="plus" size={16} /> Share
            </button>
          </>
        }
      />

      <div className="toolbar">
        <label className="search">
          <Icon name="search" size={16} />
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search value, tag, description or organisation" aria-label="Search indicators" />
        </label>
        <select value={filters.severity} onChange={set('severity')} aria-label="Severity">
          <option value="">All severities</option>
          {['Critical', 'High', 'Medium', 'Low'].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select value={filters.status} onChange={set('status')} aria-label="Status">
          <option value="">Active statuses</option>
          <option value="verified">Verified</option>
          <option value="active">Active</option>
          <option value="disputed">Disputed</option>
          <option value="revoked">Revoked</option>
          <option value="expired">Expired</option>
        </select>
        <select value={filters.type} onChange={set('type')} aria-label="Indicator type">
          <option value="">All types</option>
          {Object.entries(IOC_LABELS).map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
        <select value={filters.threatType} onChange={set('threatType')} aria-label="Threat category">
          <option value="">All categories</option>
          {THREAT_TYPES.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </select>
        <select value={filters.scope} onChange={set('scope')} aria-label="Scope">
          <option value="">Ledger + private</option>
          <option value="ledger">Shared ledger</option>
          <option value="private">Private (TLP:RED)</option>
        </select>
        <select value={filters.sort} onChange={set('sort')} aria-label="Sort">
          <option value="recent">Recently active</option>
          <option value="score">Highest trust</option>
          <option value="oldest">Oldest first</option>
        </select>
        {active > 0 && (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => {
              setFilters(EMPTY);
              setSearch('');
              navigate('indicators');
            }}
          >
            Clear {active}
          </button>
        )}
      </div>

      {data?.pending && data.pending.length > 0 && (
        <div className="note note-info">
          <span className="spinner spinner-sm" /> {data.pending.length} signed {data.pending.length === 1 ? 'transaction is' : 'transactions are'} waiting to be
          sealed into the next block.
        </div>
      )}
      {error && <ErrorNote message={error} />}

      <Card className="table-card">
        {!data && loading ? (
          <Spinner />
        ) : data && data.data.length ? (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>TLP</th>
                  <th>Trust</th>
                  <th>Status</th>
                  <th>Reported by</th>
                </tr>
              </thead>
              <tbody>
                {data.data.map((i) => (
                  <tr
                    key={`${i.scope}-${i.key}`}
                    className="clickable"
                    tabIndex={0}
                    onClick={() => navigate('indicators', i.key)}
                    onKeyDown={(e) => e.key === 'Enter' && navigate('indicators', i.key)}
                  >
                    <td>
                      <div className="ioc-cell">
                        <TypeChip type={i.type} />
                        {i.sealed && !i.unsealed ? (
                          <span className="muted small">Encrypted · shared with {(i.recipients?.length || 1) - 1} org(s)</span>
                        ) : (
                          <span className={`mono ioc ${i.status === 'revoked' ? 'struck' : ''}`} title={i.value}>
                            {middleTruncate(i.value, 34)}
                          </span>
                        )}
                        {i.sealed && (
                          <span className="chip chip-sealed" title={i.unsealed ? 'Encrypted TLP:AMBER. Decrypted for you because your organisation is a recipient.' : 'Encrypted TLP:AMBER. Your organisation is not a recipient.'}>
                            <Icon name="lock" size={11} /> {i.unsealed ? 'encrypted' : 'sealed'}
                          </span>
                        )}
                        {i.scope === 'private' && (
                          <span className="chip chip-private" title="Stored only on this node">
                            <Icon name="lock" size={11} /> private
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="nowrap">{threatLabel(i.threatType)}</td>
                    <td>{i.severity ? <SeverityBadge severity={i.severity} /> : <span className="muted">—</span>}</td>
                    <td>
                      <TlpBadge tlp={i.tlp} />
                    </td>
                    <td>{i.sealed && !i.unsealed ? <span className="muted">—</span> : <ScoreBar score={i.score} />}</td>
                    <td>
                      <div className="cell-stack">
                        <StatusBadge status={i.status} />
                        {i.expiresAt && i.status !== 'revoked' && (
                          <span className="small muted nowrap" title={dateTime(i.expiresAt)}>
                            {i.status === 'expired' ? 'expired' : 'expires'} {timeUntil(i.expiresAt)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div className="cell-stack">
                        <span className="nowrap">{i.origin?.nodeName}</span>
                        <span className="small muted nowrap">{timeAgo(i.lastSeen)}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title={active ? 'No indicators match these filters' : 'No indicators yet'}>
            {active ? 'Try clearing a filter.' : 'Share the first indicator to start building the ledger.'}
          </Empty>
        )}
        {data && (
          <div className="table-foot">
            <span className="muted small">{data.total} indicators</span>
            <Pager page={data.page} pages={data.pages} onPage={setPage} />
          </div>
        )}
      </Card>

      <Drawer open={Boolean(openKey)} onClose={() => navigate('indicators')} label="Indicator details">
        {openKey && <IndicatorPanel indicatorKey={openKey} />}
      </Drawer>
    </>
  );
}

function IndicatorPanel({ indicatorKey }: { indicatorKey: string }) {
  const { data, error, loading, reload } = useApi<IndicatorDetail>(`/indicators/${indicatorKey}`);
  const [comment, setComment] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const toast = useToast();

  if (!data) return loading ? <Spinner /> : <ErrorNote message={error || 'Not found'} />;
  const { data: ind, provenance, permissions } = data;
  const confirms = ind.votes?.filter((v) => v.verdict === 'confirm') || [];
  const disputes = ind.votes?.filter((v) => v.verdict === 'dispute') || [];

  async function vote(verdict: Verdict) {
    setBusy(true);
    try {
      const res = await api.post<{ message: string }>(`/indicators/${ind.key}/vote`, { verdict, comment });
      toast(res.message, 'success');
      setComment('');
      reload();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    setBusy(true);
    try {
      const res = await api.post<{ message: string }>(`/indicators/${ind.key}/revoke${ind.scope === 'private' ? '?scope=private' : ''}`, { reason });
      toast(res.message, 'success');
      setConfirmRevoke(false);
      if (ind.scope === 'private') navigate('indicators');
      else reload();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel">
      <div className="panel-head">
        <div className="badges">
          <TypeChip type={ind.type} />
          {ind.severity && <SeverityBadge severity={ind.severity} />}
          <TlpBadge tlp={ind.tlp} />
          <StatusBadge status={ind.status} />
        </div>
        <div className="ioc-big">
          {ind.sealed && !ind.unsealed ? (
            <span className="muted">
              <Icon name="lock" size={16} /> Encrypted
            </span>
          ) : (
            <>
              <span className={`mono ${ind.status === 'revoked' ? 'struck' : ''}`}>{ind.value}</span>
              <button type="button" className="icon-btn" onClick={() => { copy(ind.value); toast('Copied to clipboard'); }} aria-label="Copy value">
                <Icon name="copy" size={16} />
              </button>
            </>
          )}
        </div>
        <p className="muted">
          {threatLabel(ind.threatType)} · first reported by <strong>{ind.origin.nodeName}</strong> {timeAgo(ind.firstSeen)}
        </p>
      </div>

      {ind.scope === 'private' && (
        <div className="note note-info">
          <Icon name="lock" size={16} /> TLP:RED. This indicator is stored only on this node and was never broadcast to the network.
        </div>
      )}
      {ind.sealed && (
        <div className="note note-info">
          <Icon name="lock" size={16} />{' '}
          {ind.unsealed
            ? 'TLP:AMBER, end-to-end encrypted. Decrypted on this node because your organisation is a recipient. Other nodes store only the ciphertext.'
            : ind.unsealError
              ? ind.unsealError
              : "TLP:AMBER, end-to-end encrypted. Your organisation is not a recipient, so this node can verify the block and signature but cannot read the contents."}
          <div className="small">
            Readable by: {(ind.recipients || []).map((r) => r.nodeName || r.nodeId).join(', ')}
          </div>
        </div>
      )}
      {ind.status === 'expired' && (
        <div className="note note-info">
          <Icon name="clock" size={16} /> Expired {timeAgo(ind.expiresAt)} after {ind.ttlDays} days without a new report or confirmation.
          {ind.scope === 'ledger' && ' Confirming it or reporting it again renews it.'}
        </div>
      )}
      {ind.revoked && (
        <div className="note note-warn">
          <Icon name="ban" size={16} /> Revoked by {ind.revoked.nodeName} ({ind.revoked.author}) {timeAgo(ind.revoked.timestamp)}
          {ind.revoked.reason && <>: “{ind.revoked.reason}”</>}
        </div>
      )}

      {!(ind.sealed && !ind.unsealed) && (
        <div className="trust">
          <div className="trust-score">
            <span className="trust-num">{ind.score}</span>
            <span className="muted small">trust score</span>
          </div>
          <dl className="trust-facts">
            <div>
              <dt>Reporters</dt>
              <dd>{ind.reporters?.length || 0}</dd>
            </div>
            <div>
              <dt>Confirmations</dt>
              <dd className="text-good" title="Weighted by each organisation's reputation">
                {confirms.length}
                {weighted(ind.weightedConfirmations, confirms.length)}
              </dd>
            </div>
            <div>
              <dt>Disputes</dt>
              <dd className="text-bad" title="Weighted by each organisation's reputation">
                {disputes.length}
                {weighted(ind.weightedDisputes, disputes.length)}
              </dd>
            </div>
            <div>
              <dt>Confidence</dt>
              <dd>{ind.confidence}%</dd>
            </div>
            {ind.expiresAt && (
              <div>
                <dt>Freshness</dt>
                <dd title={ind.baseScore !== undefined ? `Score before ageing: ${ind.baseScore}` : undefined}>{ind.freshness ?? 100}%</dd>
              </div>
            )}
            {ind.expiresAt && (
              <div>
                <dt>{ind.status === 'expired' ? 'Expired' : 'Expires'}</dt>
                <dd title={dateTime(ind.expiresAt)}>{timeUntil(ind.expiresAt)}</dd>
              </div>
            )}
          </dl>
        </div>
      )}

      {ind.description && <p className="desc">{ind.description}</p>}
      {ind.tags.length > 0 && (
        <div className="tags">
          {ind.tags.map((t) => (
            <span key={t} className="tag">
              #{t}
            </span>
          ))}
        </div>
      )}

      {permissions.canVote && (
        <section className="panel-section">
          <h3>Your organisation's assessment</h3>
          {permissions.myVote && (
            <p className="small muted">
              You previously voted to <strong>{permissions.myVote}</strong>. Voting again replaces it.
            </p>
          )}
          <textarea value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Optional comment: what did you observe?" rows={2} maxLength={500} />
          <div className="btn-row">
            <button type="button" className="btn btn-good" disabled={busy} onClick={() => vote('confirm')}>
              <Icon name="thumbsUp" size={16} /> Confirm
            </button>
            <button type="button" className="btn btn-bad" disabled={busy} onClick={() => vote('dispute')}>
              <Icon name="thumbsDown" size={16} /> Dispute
            </button>
          </div>
        </section>
      )}

      <section className="panel-section">
        <h3>Reported by</h3>
        <ul className="people">
          {ind.reporters?.map((r) => (
            <li key={r.nodeId}>
              <span className="org-avatar sm">{r.nodeName.slice(0, 2).toUpperCase()}</span>
              <div>
                <strong>{r.nodeName}</strong> <span className="muted small">· {r.author} · {timeAgo(r.timestamp)}</span>
                <div className="small">
                  <SeverityBadge severity={r.severity} /> <span className="muted">confidence {r.confidence}%</span>
                </div>
                {r.description && r.description !== ind.description && <p className="small quote">{r.description}</p>}
              </div>
            </li>
          ))}
        </ul>
      </section>

      {(ind.votes?.length || 0) > 0 && (
        <section className="panel-section">
          <h3>Votes from other organisations</h3>
          <ul className="people">
            {ind.votes!.map((v) => (
              <li key={v.nodeId}>
                <span className={`vote-icon ${v.verdict}`}>
                  <Icon name={v.verdict === 'confirm' ? 'thumbsUp' : 'thumbsDown'} size={14} />
                </span>
                <div>
                  <strong>{v.nodeName}</strong> <span className="muted small">{v.verdict === 'confirm' ? 'confirmed' : 'disputed'} · {v.author} · {timeAgo(v.timestamp)}</span>
                  {v.weight !== undefined && (
                    <span className={`chip chip-weight ${v.weight > 1 ? 'up' : v.weight < 1 ? 'down' : ''}`} title="Vote weight from this organisation's reputation (1.0 = new organisation)">
                      weight ×{v.weight.toFixed(1)}
                    </span>
                  )}
                  {v.comment && <p className="small quote">{v.comment}</p>}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {provenance.length > 0 && (
        <section className="panel-section">
          <h3>On-chain provenance</h3>
          <ol className="timeline">
            {provenance.map((p) => (
              <li key={p.txId}>
                <div className="timeline-head">
                  <span className="mono small">{p.type.replace('INDICATOR_', '')}</span>
                  <span className="muted small">{p.nodeName}</span>
                  {p.signatureValid ? (
                    <span className="check check-ok small">
                      <Icon name="check" size={12} /> signature valid
                    </span>
                  ) : (
                    <span className="check check-bad small">
                      <Icon name="x" size={12} /> bad signature
                    </span>
                  )}
                </div>
                <div className="small muted">
                  <button type="button" className="link" onClick={() => navigate('ledger', p.blockIndex)}>
                    Block #{p.blockIndex}
                  </button>{' '}
                  · tx <Hash value={p.txId} n={10} label="Transaction" /> · {dateTime(p.timestamp)}
                </div>
                <div className="btn-row" style={{ marginTop: 6 }}>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('verify', p.txId)} title="Verify this record independently in your browser">
                    <Icon name="shield" size={13} /> Verify
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    title="Download a self-contained integrity receipt (JSON)"
                    onClick={() =>
                      api
                        .download(`/ledger/receipt/${p.txId}?download=1`, `threatledger-receipt-${p.txId.slice(0, 12)}.json`)
                        .catch((err: Error) => toast(err.message, 'error'))
                    }
                  >
                    <Icon name="download" size={13} /> Receipt
                  </button>
                </div>
              </li>
            ))}
          </ol>
        </section>
      )}

      {permissions.canRevoke && (
        <section className="panel-section danger-zone">
          {confirmRevoke ? (
            <>
              <h3>{ind.scope === 'private' ? 'Delete private indicator' : 'Revoke this indicator'}</h3>
              <p className="small muted">
                {ind.scope === 'private'
                  ? 'This removes it from this node.'
                  : 'Revocation is recorded on the ledger and propagated to every peer. The original report stays in the chain history.'}
              </p>
              {ind.scope === 'ledger' && (
                <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason, e.g. confirmed false positive" maxLength={500} />
              )}
              <div className="btn-row">
                <button type="button" className="btn btn-bad" disabled={busy} onClick={revoke}>
                  {ind.scope === 'private' ? 'Delete' : 'Revoke on ledger'}
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => setConfirmRevoke(false)}>
                  Cancel
                </button>
              </div>
            </>
          ) : (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmRevoke(true)}>
              <Icon name="ban" size={14} /> {ind.scope === 'private' ? 'Delete…' : 'Revoke…'}
            </button>
          )}
        </section>
      )}

      <p className="small muted panel-foot">
        Indicator key <Hash value={ind.key} n={16} label="Indicator key" />
      </p>
    </div>
  );
}

// Shows the reputation-weighted total next to a raw vote count when they differ.
function weighted(total: number | undefined, count: number) {
  if (total === undefined || Math.abs(total - count) < 0.01) return null;
  return <span className="small muted"> ({total.toFixed(1)} weighted)</span>;
}
