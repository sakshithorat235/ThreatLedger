import { useState } from 'react';
import { api, qs } from '../api';
import { navigate, useApi, useTicker, useToast } from '../hooks';
import type { Severity, Tlp, User } from '../types';
import { Empty, ErrorNote, Hash, Icon, PageHeader, Pager, SeverityBadge, Spinner, TlpBadge, TypeChip } from '../components/ui';
import { THREAT_TYPES, TLP_INFO, dateTime, threatLabel, timeAgo } from '../lib';
import './Reviews.css';

type ReviewStatus = 'pending' | 'approved' | 'rejected';

interface Person {
  userId: string;
  name: string;
}

interface Payload {
  type: string;
  value: string;
  threatType: string;
  severity: Severity;
  tlp: Tlp;
  confidence: number;
  tags: string[];
  description: string;
}

interface ReviewItem {
  id: string;
  status: ReviewStatus;
  key: string;
  payload: Payload;
  submittedBy: Person;
  reviewedBy: Person | null;
  reviewNote: string;
  reviewedAt: string | null;
  autoApproved: boolean;
  scope: 'ledger' | 'private' | null;
  txId: string | null;
  createdAt: string;
  onLedger?: { status: string; score: number; severity: Severity; reporters: string[]; reportedByUs: boolean };
  privateCopy?: boolean;
}

interface ReviewList {
  data: ReviewItem[];
  total: number;
  page: number;
  pages: number;
  counts: Record<ReviewStatus, number>;
  canReview: boolean;
}

const TABS: { id: ReviewStatus; label: string; icon: string }[] = [
  { id: 'pending', label: 'Pending', icon: 'clock' },
  { id: 'approved', label: 'Approved', icon: 'check' },
  { id: 'rejected', label: 'Rejected', icon: 'x' },
];

const SEVERITIES: Severity[] = ['Low', 'Medium', 'High', 'Critical'];
const TLPS: Tlp[] = ['CLEAR', 'GREEN', 'AMBER', 'RED'];

export default function Reviews({ user }: { user: User }) {
  const reviewer = user.role === 'reviewer' || user.role === 'admin';
  const [status, setStatus] = useState<ReviewStatus>('pending');
  const [mine, setMine] = useState(false);
  const [page, setPage] = useState(1);
  useTicker();

  const { data, error, loading, reload } = useApi<ReviewList>(`/reviews${qs({ status, page, limit: 10, mine: mine ? 'true' : undefined })}`);
  const counts = data?.counts;

  return (
    <>
      <PageHeader
        title={reviewer ? 'Review queue' : 'My submissions'}
        subtitle={
          reviewer
            ? 'Analyst submissions wait here. Only approved records are signed with this node’s key and written to the shared ledger.'
            : 'Indicators you submit are checked by a reviewer before they are signed onto the shared ledger.'
        }
        actions={
          <button type="button" className="btn btn-primary" onClick={() => navigate('submit')}>
            <Icon name="plus" size={16} /> {reviewer ? 'Share indicator' : 'Submit indicator'}
          </button>
        }
      />

      <div className="review-toolbar">
        <div className="tabs tabs-page" role="tablist">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={status === t.id}
              className={`tab ${status === t.id ? 'active' : ''}`}
              onClick={() => {
                setStatus(t.id);
                setPage(1);
              }}
            >
              {t.label}
              {counts && <span className={`tab-count ${t.id === 'pending' && counts.pending ? 'tab-count-hot' : ''}`}>{counts[t.id]}</span>}
            </button>
          ))}
        </div>
        {reviewer && (
          <label className="toggle">
            <input
              type="checkbox"
              checked={mine}
              onChange={(e) => {
                setMine(e.target.checked);
                setPage(1);
              }}
            />{' '}
            Only my submissions
          </label>
        )}
      </div>

      {error && <ErrorNote message={error} />}
      {!data && loading ? (
        <Spinner label="Loading submissions" />
      ) : data && data.data.length ? (
        <>
          <ul className="review-list">
            {data.data.map((item) => (
              <ReviewCard key={item.id} item={item} canAct={reviewer && item.status === 'pending'} onDone={reload} />
            ))}
          </ul>
          <Pager page={data.page} pages={data.pages} onPage={setPage} />
        </>
      ) : (
        <div className="card">
          <Empty icon={status === 'pending' ? 'inbox' : status === 'approved' ? 'check' : 'x'} title={emptyTitle(status, reviewer && !mine)}>
            {status === 'pending' && !reviewer && 'Submit an indicator and it will appear here until a reviewer decides.'}
            {status === 'pending' && reviewer && !mine && 'New analyst submissions will appear here in real time.'}
          </Empty>
        </div>
      )}
    </>
  );
}

function emptyTitle(status: ReviewStatus, all: boolean) {
  if (status === 'pending') return all ? 'The queue is clear' : 'Nothing waiting for review';
  return status === 'approved' ? 'No approved submissions yet' : 'No rejected submissions';
}

function ReviewCard({ item, canAct, onDone }: { item: ReviewItem; canAct: boolean; onDone: () => void }) {
  const p = item.payload;
  const toast = useToast();
  const [severity, setSeverity] = useState<Severity>(p.severity);
  const [tlp, setTlp] = useState<Tlp>(p.tlp);
  const [confidence, setConfidence] = useState(p.confidence);
  const [threatType, setThreatType] = useState(p.threatType);
  const [adjusting, setAdjusting] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const changed = severity !== p.severity || tlp !== p.tlp || confidence !== p.confidence || threatType !== p.threatType;

  async function approve() {
    setBusy(true);
    try {
      const overrides = changed ? { severity, tlp, confidence, threatType } : undefined;
      const res = await api.post<{ message: string }>(`/reviews/${item.id}/approve`, { note, overrides });
      toast(res.message, 'success');
      onDone();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function reject() {
    if (note.trim().length < 3) {
      toast('Add a short note explaining the rejection.', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<{ message: string }>(`/reviews/${item.id}/reject`, { note });
      toast(res.message, 'success');
      onDone();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  const shownTlp = canAct ? tlp : p.tlp;

  return (
    <li className={`card review-card review-${item.status}`}>
      <div className="review-head">
        <div className="review-ioc">
          <TypeChip type={p.type} />
          <span className="mono review-value" title={p.value}>
            {p.value}
          </span>
        </div>
        <div className="badges">
          <SeverityBadge severity={canAct ? severity : p.severity} />
          <TlpBadge tlp={shownTlp} />
          <span className="chip">{threatLabel(canAct ? threatType : p.threatType)}</span>
          <span className="chip">{canAct ? confidence : p.confidence}% confidence</span>
        </div>
      </div>

      <div className="review-meta small muted">
        <Icon name="users" size={13} /> Submitted by <strong>{item.submittedBy.name}</strong>
        <span title={dateTime(Date.parse(item.createdAt))}>· {timeAgo(Date.parse(item.createdAt))}</span>
        {item.autoApproved && <span className="chip">auto-approved · reviewer submission</span>}
      </div>

      {p.description && <p className="review-desc">{p.description}</p>}
      {p.tags.length > 0 && (
        <div className="tags">
          {p.tags.map((t) => (
            <span key={t} className="tag">
              #{t}
            </span>
          ))}
        </div>
      )}

      {item.status === 'pending' && item.onLedger && (
        <div className="note note-info">
          <Icon name="link" size={16} />
          <span>
            {item.onLedger.reportedByUs ? (
              <>Your organisation already reported this indicator. Approving updates that report.</>
            ) : (
              <>
                Already on the ledger, reported by <strong>{item.onLedger.reporters.join(', ')}</strong> (trust {item.onLedger.score}, {item.onLedger.status}).
                Approving adds your organisation as a corroborating reporter.
              </>
            )}
          </span>
        </div>
      )}
      {item.status === 'pending' && shownTlp === 'RED' && (
        <div className="note note-warn">
          <Icon name="lock" size={16} /> TLP:RED. Approving stores it privately on this node; it is never written to the shared ledger.
        </div>
      )}

      {item.status !== 'pending' && item.reviewedBy && !item.autoApproved && (
        <div className={`review-decision ${item.status}`}>
          <Icon name={item.status === 'approved' ? 'check' : 'x'} size={15} />
          <div>
            <div>
              <strong>{item.status === 'approved' ? 'Approved' : 'Rejected'}</strong> by {item.reviewedBy.name}
              {item.reviewedAt && <span className="muted"> · {timeAgo(Date.parse(item.reviewedAt))}</span>}
            </div>
            {item.reviewNote && <p className="small quote">{item.reviewNote}</p>}
          </div>
        </div>
      )}

      {item.status === 'approved' && (
        <div className="review-links small muted">
          {item.scope === 'private' ? (
            <span>
              <Icon name="lock" size={13} /> Stored privately on this node
            </span>
          ) : (
            item.txId && (
              <span>
                Ledger transaction <Hash value={item.txId} n={14} label="Transaction" />
              </span>
            )
          )}
          <button type="button" className="link" onClick={() => navigate('indicators', item.key)}>
            Open indicator <Icon name="arrowRight" size={13} />
          </button>
        </div>
      )}

      {canAct && (
        <div className="review-actions">
          {adjusting && (
            <div className="review-adjust">
              <div className="field">
                <span>Severity</span>
                <div className="segmented" role="radiogroup" aria-label="Severity">
                  {SEVERITIES.map((s) => (
                    <button
                      key={s}
                      type="button"
                      role="radio"
                      aria-checked={severity === s}
                      className={`seg sev-${s.toLowerCase()} ${severity === s ? 'active' : ''}`}
                      onClick={() => setSeverity(s)}
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>
              <label className="field">
                <span>Traffic Light Protocol</span>
                <select value={tlp} onChange={(e) => setTlp(e.target.value as Tlp)} title={TLP_INFO[tlp]}>
                  {TLPS.map((t) => (
                    <option key={t} value={t}>
                      TLP:{t}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>Category</span>
                <select value={threatType} onChange={(e) => setThreatType(e.target.value)}>
                  {THREAT_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>
                  Confidence <strong className="mono">{confidence}%</strong>
                </span>
                <input type="range" min={0} max={100} step={5} value={confidence} onChange={(e) => setConfidence(Number(e.target.value))} />
              </label>
            </div>
          )}

          <textarea
            rows={2}
            maxLength={500}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder={rejecting ? 'Why is this being rejected? The analyst will see this note.' : 'Optional review note'}
            aria-label="Review note"
          />

          <div className="btn-row">
            {rejecting ? (
              <>
                <button type="button" className="btn btn-bad" disabled={busy} onClick={reject}>
                  <Icon name="x" size={16} /> Confirm rejection
                </button>
                <button type="button" className="btn btn-ghost" disabled={busy} onClick={() => setRejecting(false)}>
                  Cancel
                </button>
              </>
            ) : (
              <>
                <button type="button" className="btn btn-good" disabled={busy} onClick={approve}>
                  <Icon name={tlp === 'RED' ? 'lock' : 'key'} size={16} /> {busy ? 'Signing…' : changed ? 'Approve with changes' : tlp === 'RED' ? 'Approve & store privately' : 'Approve & sign'}
                </button>
                <button type="button" className="btn btn-bad" disabled={busy} onClick={() => setRejecting(true)}>
                  <Icon name="x" size={16} /> Reject
                </button>
                <button type="button" className="btn btn-ghost btn-sm review-adjust-toggle" onClick={() => setAdjusting((a) => !a)} aria-expanded={adjusting}>
                  {adjusting ? 'Hide adjustments' : 'Adjust before approving'}
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </li>
  );
}
