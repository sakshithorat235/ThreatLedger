import { useMemo, useState } from 'react';
import { activeSession, api } from '../api';
import { navigate, useApi, useToast } from '../hooks';
import type { Severity, Tlp, User } from '../types';
import { Card, Icon, PageHeader, TlpBadge } from '../components/ui';
import { IOC_LABELS, THREAT_TYPES, TLP_INFO, detectType, refang } from '../lib';

const SEVERITIES: Severity[] = ['Low', 'Medium', 'High', 'Critical'];
const TLPS: Tlp[] = ['CLEAR', 'GREEN', 'AMBER', 'RED'];

interface Meta {
  threatType: string;
  severity: Severity;
  tlp: Tlp;
  confidence: number;
  tags: string;
  validDays: string;
  recipients: string[];
}

interface Recipient {
  nodeId: string;
  name: string;
  online: boolean;
}

// TLP:AMBER: choose which organisations can decrypt the indicator.
function RecipientPicker({ selected, onChange }: { selected: string[]; onChange: (ids: string[]) => void }) {
  const { data, loading } = useApi<{ data: Recipient[] }>('/indicators/recipients', { live: false });
  const orgs = data?.data || [];
  const toggle = (id: string) => onChange(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  return (
    <div className="field">
      <span>
        <Icon name="lock" size={14} /> Encrypt for (optional)
      </span>
      <span className="small muted">
        Only the organisations you tick can decrypt it. Every node still stores and verifies the block. Leave all unticked to share with the whole network, as before.
      </span>
      {loading ? (
        <span className="small muted">Loading organisations…</span>
      ) : orgs.length ? (
        <div className="recipients">
          {orgs.map((o) => (
            <label key={o.nodeId}>
              <input type="checkbox" checked={selected.includes(o.nodeId)} onChange={() => toggle(o.nodeId)} />
              <strong>{o.name}</strong>
              <span className="mono small muted">{o.nodeId}</span>
              {!o.online && <span className="chip">offline</span>}
            </label>
          ))}
        </div>
      ) : (
        <span className="small muted">No peers with an encryption key are known yet. Start the other nodes and wait for them to connect.</span>
      )}
    </div>
  );
}

function MetaFields({ meta, setMeta }: { meta: Meta; setMeta: (m: Meta) => void }) {
  return (
    <>
      <div className="form-row">
        <label className="field">
          <span>Threat category</span>
          <select value={meta.threatType} onChange={(e) => setMeta({ ...meta, threatType: e.target.value })}>
            {THREAT_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </label>
        <div className="field">
          <span>Severity</span>
          <div className="segmented" role="radiogroup" aria-label="Severity">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                role="radio"
                aria-checked={meta.severity === s}
                className={`seg sev-${s.toLowerCase()} ${meta.severity === s ? 'active' : ''}`}
                onClick={() => setMeta({ ...meta, severity: s })}
              >
                {s}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="field">
        <span>Traffic Light Protocol</span>
        <div className="tlp-options" role="radiogroup" aria-label="TLP">
          {TLPS.map((t) => (
            <button
              key={t}
              type="button"
              role="radio"
              aria-checked={meta.tlp === t}
              className={`tlp-option ${meta.tlp === t ? 'active' : ''}`}
              onClick={() => setMeta({ ...meta, tlp: t })}
            >
              <TlpBadge tlp={t} />
              <span className="small muted">{TLP_INFO[t]}</span>
            </button>
          ))}
        </div>
      </div>

      {meta.tlp === 'AMBER' && <RecipientPicker selected={meta.recipients} onChange={(recipients) => setMeta({ ...meta, recipients })} />}

      <div className="form-row">
        <label className="field">
          <span>
            Confidence <strong className="mono">{meta.confidence}%</strong>
          </span>
          <input type="range" min={0} max={100} step={5} value={meta.confidence} onChange={(e) => setMeta({ ...meta, confidence: Number(e.target.value) })} />
        </label>
        <label className="field">
          <span>Tags</span>
          <input value={meta.tags} onChange={(e) => setMeta({ ...meta, tags: e.target.value })} placeholder="comma separated, e.g. emotet, banking" />
        </label>
      </div>

      <label className="field">
        <span>Valid for (days)</span>
        <input
          type="number"
          min={1}
          max={730}
          step={1}
          value={meta.validDays}
          onChange={(e) => setMeta({ ...meta, validDays: e.target.value })}
          placeholder="Default by type: IP 30 · domain/URL 90 · email 180 · hash/CVE 365"
        />
        <span className="small muted">The trust score fades as the indicator ages and it expires after this. A new report or confirmation renews it.</span>
      </label>
    </>
  );
}

const DEFAULT_META: Meta = { threatType: 'malware', severity: 'Medium', tlp: 'GREEN', confidence: 70, tags: '', validDays: '', recipients: [] };

// Analysts' submissions go through the review queue. The role is read from
// the server so a role change applies without signing in again.
function useNeedsReview() {
  const { data } = useApi<{ user: User }>('/auth/me', { live: false });
  return (data?.user.role ?? activeSession()?.user.role) === 'analyst';
}

export default function Submit() {
  const [tab, setTab] = useState<'single' | 'bulk'>('single');
  const needsReview = useNeedsReview();
  return (
    <>
      <PageHeader
        title="Share threat intelligence"
        subtitle="Indicators are signed with your organisation's node key, sealed into a block and replicated to every peer."
      />
      {needsReview && (
        <div className="note note-info">
          <Icon name="inbox" size={16} />
          <span>
            As an analyst, your submissions are checked by a reviewer before they are signed onto the shared ledger. Track them under{' '}
            <button type="button" className="link" onClick={() => navigate('reviews')}>
              My submissions
            </button>
            .
          </span>
        </div>
      )}
      <div className="tabs tabs-page" role="tablist">
        <button type="button" role="tab" aria-selected={tab === 'single'} className={`tab ${tab === 'single' ? 'active' : ''}`} onClick={() => setTab('single')}>
          Single indicator
        </button>
        <button type="button" role="tab" aria-selected={tab === 'bulk'} className={`tab ${tab === 'bulk' ? 'active' : ''}`} onClick={() => setTab('bulk')}>
          Bulk import
        </button>
      </div>
      {tab === 'single' ? <SingleForm needsReview={needsReview} /> : <BulkForm needsReview={needsReview} />}
    </>
  );
}

function SingleForm({ needsReview }: { needsReview: boolean }) {
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [meta, setMeta] = useState<Meta>(DEFAULT_META);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{ message: string; key?: string; txId?: string; scope: string } | null>(null);
  const toast = useToast();

  const detected = value.trim() ? detectType(value) : null;
  const refanged = refang(value);

  async function submit() {
    setError('');
    if (!value.trim()) return setError('Enter an indicator value.');
    if (!detected) return setError('That does not look like an IP, domain, URL, email, file hash or CVE.');
    setBusy(true);
    try {
      const res = await api.post<{ message: string; key?: string; txId?: string; scope: string; indicator?: { key: string } }>('/indicators', {
        value,
        description,
        ...meta,
        recipients: meta.tlp === 'AMBER' ? meta.recipients : [],
      });
      setResult({ ...res, key: res.key || res.indicator?.key });
      toast(
        res.scope === 'review'
          ? 'Sent for review'
          : res.scope === 'private'
            ? 'Stored privately on this node'
            : meta.tlp === 'AMBER' && meta.recipients.length
              ? 'Encrypted, signed and queued for the next block'
              : 'Indicator signed and queued for the next block',
        'success',
      );
      setValue('');
      setDescription('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid-2-1">
      <Card>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <label className="field">
            <span>Indicator value</span>
            <input
              className="mono input-lg"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="IP, domain, URL, email, MD5/SHA-1/SHA-256 or CVE. Defanged values are fine."
              autoFocus
            />
            <span className="field-hint">
              {value.trim() ? (
                detected ? (
                  <>
                    <Icon name="check" size={13} className="text-good" /> Detected <strong>{IOC_LABELS[detected]}</strong>
                    {refanged !== value.trim() && (
                      <>
                        {' '}
                        · refanged to <span className="mono">{refanged}</span>
                      </>
                    )}
                  </>
                ) : (
                  <>
                    <Icon name="alert" size={13} className="text-bad" /> Not a recognised indicator type
                  </>
                )
              ) : (
                'The type is detected automatically.'
              )}
            </span>
          </label>

          <MetaFields meta={meta} setMeta={setMeta} />

          <label className="field">
            <span>Context</span>
            <textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              rows={3}
              maxLength={1000}
              placeholder="What was observed, where, and why it is malicious. This helps other organisations triage."
            />
          </label>

          {error && <div className="note note-error">{error}</div>}
          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <Icon name={meta.tlp === 'RED' || (meta.tlp === 'AMBER' && meta.recipients.length) ? 'lock' : 'key'} size={16} />{' '}
              {busy
                ? needsReview
                  ? 'Submitting…'
                  : 'Signing…'
                : needsReview
                  ? 'Submit for review'
                  : meta.tlp === 'RED'
                    ? 'Store privately'
                    : meta.tlp === 'AMBER' && meta.recipients.length
                      ? `Encrypt for ${meta.recipients.length} & share`
                      : 'Sign & share'}
            </button>
          </div>
        </form>
      </Card>

      <div className="stack">
        {result && (
          <Card title={result.scope === 'review' ? 'Sent for review' : result.scope === 'private' ? 'Stored privately' : 'Queued for the ledger'}>
            <p className="small">{result.message}</p>
            {result.txId && (
              <p className="small muted">
                Transaction <span className="mono">{result.txId.slice(0, 16)}…</span>
              </p>
            )}
            {result.scope === 'review' ? (
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('reviews')}>
                View my submissions <Icon name="arrowRight" size={14} />
              </button>
            ) : (
              result.key && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('indicators', result.key!)}>
                  Open indicator <Icon name="arrowRight" size={14} />
                </button>
              )
            )}
          </Card>
        )}
        <Card title="What happens next">
          <ol className="steps">
            <li>
              <strong>Signed.</strong> Your node signs the report with its Ed25519 private key. The signature proves which organisation shared it.
            </li>
            <li>
              <strong>Sealed.</strong> Within a few seconds it's packed into a block whose hash links to the previous block.
            </li>
            <li>
              <strong>Replicated.</strong> The block is gossiped to every peer, which re-verifies every hash and signature before accepting it.
            </li>
            <li>
              <strong>Scored.</strong> Other organisations confirm or dispute it, which moves its trust score and your reputation.
            </li>
          </ol>
        </Card>
      </div>
    </div>
  );
}

function BulkForm({ needsReview }: { needsReview: boolean }) {
  const [text, setText] = useState('');
  const [meta, setMeta] = useState<Meta>(DEFAULT_META);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ accepted: { value: string; type: string; scope: string }[]; rejected: { value: string; error: string }[] } | null>(null);
  const [error, setError] = useState('');
  const toast = useToast();

  const lines = useMemo(
    () =>
      text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#')),
    [text],
  );
  const recognised = lines.filter((l) => detectType(l)).length;

  async function submit() {
    setError('');
    setResult(null);
    if (!lines.length) return setError('Paste at least one indicator.');
    setBusy(true);
    try {
      const res = await api.post<NonNullable<typeof result>>('/indicators/bulk', { text, defaults: meta });
      setResult(res);
      toast(needsReview ? `${res.accepted.length} indicators sent for review` : `${res.accepted.length} indicators signed and queued`, 'success');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid-2-1">
      <Card>
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <label className="field">
            <span>Indicators, one per line</span>
            <textarea
              className="mono"
              rows={10}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={'# Lines starting with # are ignored\n198.51.100.23\nhxxps://login-portal[.]example/verify\nCVE-2024-3400\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
            />
            <span className="field-hint">
              {lines.length ? (
                <>
                  {recognised} of {lines.length} lines recognised
                  {recognised < lines.length && <span className="text-bad"> · {lines.length - recognised} will be rejected</span>}
                </>
              ) : (
                'Up to 500 indicators per import.'
              )}
            </span>
          </label>
          <h3 className="mini-title">Applied to every indicator</h3>
          <MetaFields meta={meta} setMeta={setMeta} />
          {error && <div className="note note-error">{error}</div>}
          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={busy || !lines.length}>
              <Icon name="upload" size={16} /> {busy ? 'Importing…' : `Import ${lines.length || ''}`}
            </button>
          </div>
        </form>
      </Card>
      <div className="stack">
        {result ? (
          <Card title="Import result" subtitle={`${result.accepted.length} accepted · ${result.rejected.length} rejected`}>
            <ul className="result-list">
              {result.rejected.map((r, i) => (
                <li key={`r${i}`} className="text-bad">
                  <Icon name="x" size={14} /> <span className="mono">{r.value}</span>
                  <div className="small muted">{r.error}</div>
                </li>
              ))}
              {result.accepted.map((a, i) => (
                <li key={`a${i}`}>
                  <Icon name="check" size={14} className="text-good" /> <span className="mono">{a.value}</span>{' '}
                  <span className="small muted">
                    {IOC_LABELS[a.type]} {a.scope === 'private' ? '· private' : a.scope === 'review' ? '· pending review' : ''}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        ) : (
          <Card title="Tips">
            <ul className="steps">
              <li>Defanged values like <span className="mono">hxxp://evil[.]example</span> are refanged automatically.</li>
              <li>Duplicates in the same import are skipped.</li>
              <li>If another organisation already shared an indicator, your report counts as corroboration and raises its trust score.</li>
            </ul>
          </Card>
        )}
      </div>
    </div>
  );
}
