import { useApi, navigate, useTicker } from '../hooks';
import type { ActivityItem, Stats } from '../types';
import { ActivityChart, BarList } from '../components/charts';
import { Card, Empty, ErrorNote, Icon, PageHeader, ScoreBar, SeverityBadge, Spinner, Stat, StatusBadge, TypeChip } from '../components/ui';
import { IOC_LABELS, fmt, middleTruncate, threatLabel, timeAgo } from '../lib';

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'var(--critical)',
  High: 'var(--serious)',
  Medium: 'var(--warning)',
  Low: 'var(--neutral)',
};

function activityText(a: ActivityItem) {
  if (a.type === 'INDICATOR_SUBMIT') return { icon: 'plus', verb: 'reported', target: a.value || '' };
  if (a.type === 'INDICATOR_SUBMIT_SEALED') return { icon: 'lock', verb: 'shared an indicator', target: a.value || 'encrypted' };
  if (a.type === 'INDICATOR_VOTE') return { icon: a.verdict === 'confirm' ? 'thumbsUp' : 'thumbsDown', verb: a.verdict === 'confirm' ? 'confirmed' : 'disputed', target: 'an indicator' };
  return { icon: 'ban', verb: 'revoked', target: 'an indicator' };
}

export default function Dashboard({ nodeName }: { nodeName: string }) {
  const { data, error, loading } = useApi<{ data: Stats }>('/stats');
  useTicker();
  const s = data?.data;

  if (!s) return loading ? <Spinner label="Loading network overview" /> : <ErrorNote message={error || 'Could not load stats.'} />;
  const t = s.totals;

  return (
    <>
      <PageHeader
        title="Network overview"
        subtitle={
          <>
            Shared intelligence across <strong>{t.organisations}</strong> organisations, as seen from <strong>{nodeName}</strong>
          </>
        }
        actions={
          <button type="button" className="btn btn-primary" onClick={() => navigate('submit')}>
            <Icon name="plus" size={16} /> Share indicator
          </button>
        }
      />
      {error && <ErrorNote message={error} />}

      <div className="stats-grid">
        <Stat label="Shared indicators" value={fmt(t.indicators)} hint={t.private ? `+${t.private} private (TLP:RED)` : 'on the ledger'} />
        <Stat label="Verified" value={fmt(t.verified)} hint="corroborated by 3+ orgs" tone="good" />
        <Stat label="Critical severity" value={fmt(t.critical)} hint="active indicators" tone="critical" />
        <Stat label="Disputed" value={fmt(t.disputed)} hint={`${t.revoked} revoked${t.expired ? ` · ${t.expired} expired` : ''}`} tone="warn" />
        <Stat label="Ledger height" value={`#${fmt(t.blocks)}`} hint={t.pending ? `${t.pending} pending tx` : 'all sealed'} />
        <Stat
          label="Peers online"
          value={`${t.peersOnline}/${t.peersTotal}`}
          hint={t.peersTotal && t.peersOnline === t.peersTotal ? 'fully connected' : 'some peers offline'}
        />
      </div>

      <div className="grid-2-1">
        <Card title="Ledger activity" subtitle={`${fmt(t.transactions14d)} transactions in the last 14 days`}>
          <ActivityChart data={s.timeline} />
        </Card>
        <Card title="Severity" subtitle="Active shared indicators">
          <BarList items={s.bySeverity} colorFor={(k) => SEVERITY_COLORS[k]} onSelect={(k) => navigate('indicators', `severity=${k}`)} />
          <div className="divider" />
          <dl className="mini-facts">
            <div>
              <dt>Organisations</dt>
              <dd>{t.organisations}</dd>
            </div>
            <div>
              <dt>Transactions (14d)</dt>
              <dd>{fmt(t.transactions14d)}</dd>
            </div>
            <div>
              <dt>Private</dt>
              <dd>{t.private}</dd>
            </div>
          </dl>
        </Card>
      </div>

      <div className="grid-2">
        <Card
          title="Highest-trust threats"
          subtitle="Ranked by network trust score"
          actions={
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('indicators')}>
              View all <Icon name="arrowRight" size={14} />
            </button>
          }
        >
          {s.top.length ? (
            <ul className="rank-list">
              {s.top.map((i) => (
                <li key={i.key}>
                  <button type="button" className="rank-row" onClick={() => navigate('indicators', i.key)}>
                    <span className="rank-main">
                      <span className="mono ioc">{middleTruncate(i.value, 40)}</span>
                      <span className="rank-meta">
                        <TypeChip type={i.type} /> {threatLabel(i.threatType)} · {i.reporters} {i.reporters === 1 ? 'reporter' : 'reporters'}
                      </span>
                    </span>
                    <SeverityBadge severity={i.severity} />
                    <ScoreBar score={i.score} />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <Empty title="No indicators yet">Share the first indicator to start the ledger.</Empty>
          )}
        </Card>

        <Card title="Live ledger feed" subtitle="Latest confirmed transactions from every organisation">
          {s.recent.length ? (
            <ul className="feed">
              {s.recent.map((a) => {
                const txt = activityText(a);
                return (
                  <li key={a.txId}>
                    <span className={`feed-icon feed-${a.type.toLowerCase()} ${a.verdict || ''}`}>
                      <Icon name={txt.icon} size={14} />
                    </span>
                    <div className="feed-body">
                      <div>
                        <strong>{a.nodeName}</strong> <span className="muted">{txt.verb}</span>{' '}
                        {a.type === 'INDICATOR_SUBMIT' ? <span className="mono ioc">{middleTruncate(txt.target, 34)}</span> : txt.target}
                      </div>
                      <div className="small muted">
                        {a.author} ·{' '}
                        <button type="button" className="link" onClick={() => navigate('ledger', a.blockIndex)}>
                          block #{a.blockIndex}
                        </button>{' '}
                        · {timeAgo(a.timestamp)}
                      </div>
                    </div>
                    {a.severity && <SeverityBadge severity={a.severity} />}
                  </li>
                );
              })}
            </ul>
          ) : (
            <Empty icon="blocks" title="No transactions yet" />
          )}
        </Card>
      </div>

      <div className="grid-3">
        <Card title="Indicator types">
          <BarList items={s.byType} labelFor={(k) => IOC_LABELS[k] || k} onSelect={(k) => navigate('indicators', `type=${k}`)} />
        </Card>
        <Card title="Threat categories">
          <BarList items={s.byThreatType} labelFor={threatLabel} onSelect={(k) => navigate('indicators', `threatType=${k}`)} />
        </Card>
        <Card
          title="Contributor reputation"
          subtitle="Earned through confirmations from other organisations"
          actions={
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('network')}>
              Network <Icon name="arrowRight" size={14} />
            </button>
          }
        >
          <div className="org-list-wrap">
          <ul className="org-list">
            {s.organisations.map((o) => (
              <li key={o.nodeId}>
                <span className="org-avatar" aria-hidden="true">
                  {o.name.slice(0, 2).toUpperCase()}
                </span>
                <span className="org-main">
                  <strong>{o.name}</strong>
                  <span className="small muted">
                    {o.submissions} reported · {o.confirmationsReceived} confirmations · {o.disputesReceived} disputes
                  </span>
                </span>
                <ScoreBar score={o.reputation} />
              </li>
            ))}
          </ul>
          </div>
        </Card>
      </div>
      <p className="small muted footnote">
        <StatusBadge status="verified" /> means at least three organisations independently reported or confirmed the indicator. Votes are weighted by each organisation's reputation.
      </p>
    </>
  );
}
