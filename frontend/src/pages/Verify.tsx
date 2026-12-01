import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import { navigate } from '../hooks';
import { Card, Hash, Icon, PageHeader, SeverityBadge, TypeChip } from '../components/ui';
import { dateTime, middleTruncate, threatLabel } from '../lib';
import type { Severity } from '../types';
import { TAMPER_SCENARIOS, parseReceipt, tamper, verifyReceipt, type Receipt, type Step, type VerificationResult } from '../verify';
import './Verify.css';

const TX_LABEL: Record<string, string> = {
  INDICATOR_SUBMIT: 'Indicator report',
  INDICATOR_SUBMIT_SEALED: 'Encrypted indicator report (TLP:AMBER)',
  INDICATOR_VOTE: 'Vote',
  INDICATOR_REVOKE: 'Revocation',
};

const VERDICT_COPY: Record<VerificationResult['verdict'], { icon: string; title: string; body: string }> = {
  verified: {
    icon: 'check',
    title: 'Verified independently in your browser',
    body: 'Every hash, Merkle path and Ed25519 signature checked out using WebCrypto on this device. No trust in the server is required.',
  },
  partial: {
    icon: 'alert',
    title: 'Partially verified',
    body: 'No check failed, but some could not be completed in this browser. See the details below.',
  },
  failed: {
    icon: 'x',
    title: 'Verification failed',
    body: 'This receipt has been altered or is not genuine. The failing checks below show exactly what does not match.',
  },
};

const STEP_ICON: Record<Step['status'], string> = { pass: 'check', fail: 'x', warn: 'alert', skip: 'clock' };

export default function Verify({ param }: { param?: string }) {
  const [text, setText] = useState('');
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [shown, setShown] = useState(0);
  const [error, setError] = useState('');
  const [source, setSource] = useState<string | null>(null);
  const [fetchedFor, setFetchedFor] = useState<string | null>(null);
  const [tampered, setTampered] = useState<string | null>(null);
  const [scenario, setScenario] = useState(TAMPER_SCENARIOS[0].id);
  const fileRef = useRef<HTMLInputElement>(null);
  const runId = useRef(0);

  async function run(r: Receipt, tamperedWith: string | null = null) {
    const id = ++runId.current;
    setError('');
    setTampered(tamperedWith);
    setResult(null);
    setShown(0);
    try {
      const res = await verifyReceipt(r);
      if (id !== runId.current) return;
      setResult(res);
    } catch (err) {
      if (id === runId.current) setError(`Verification could not run: ${(err as Error).message}`);
    }
  }

  // Reveal the checklist one step at a time.
  useEffect(() => {
    if (!result || shown >= result.steps.length) return;
    const t = setTimeout(() => setShown((s) => s + 1), shown === 0 ? 120 : 170);
    return () => clearTimeout(t);
  }, [result, shown]);

  // #/verify/<txId> fetches the receipt from the connected node.
  const loadingRemote = Boolean(param) && fetchedFor !== param;
  useEffect(() => {
    if (!param) return;
    let cancelled = false;
    api
      .get<{ data: Receipt }>(`/ledger/receipt/${encodeURIComponent(param)}`)
      .then((res) => {
        if (cancelled) return;
        const r = parseReceipt(res.data);
        setText(JSON.stringify(r, null, 2));
        setReceipt(r);
        setSource(`Fetched from ${r.issuedBy?.name || 'your node'}. Verification below runs locally, not on the node.`);
        run(r);
      })
      .catch((err: Error) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setFetchedFor(param));
    return () => {
      cancelled = true;
    };
  }, [param]);

  function verifyText(value = text) {
    try {
      const r = parseReceipt(value);
      setReceipt(r);
      setSource(null);
      run(r);
    } catch (err) {
      setReceipt(null);
      setResult(null);
      setError((err as Error).message);
    }
  }

  async function onFile(file: File | undefined) {
    if (!file) return;
    const content = await file.text();
    setText(content);
    verifyText(content);
  }

  function download() {
    if (!receipt) return;
    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threatledger-receipt-${receipt.transaction.id.slice(0, 12)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const done = result && shown >= result.steps.length;
  const passed = result?.steps.filter((s) => s.status === 'pass').length ?? 0;

  return (
    <>
      <PageHeader
        title="Verify integrity proof"
        subtitle="Check a ThreatLedger receipt yourself. The maths runs in your browser, so you don't have to trust any node."
        actions={
          receipt && (
            <button type="button" className="btn btn-ghost" onClick={download}>
              <Icon name="download" size={16} /> Download receipt
            </button>
          )
        }
      />

      <div className="grid-2-1">
        <Card title="Receipt" subtitle="Paste a receipt, upload a .json file, or open one from an indicator's provenance.">
          <div className="form">
            <textarea
              className="mono vf-input"
              rows={8}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder='{"format": "threatledger-receipt/v1", "transaction": { … }, "merkleProof": [ … ] }'
              aria-label="Receipt JSON"
              spellCheck={false}
            />
            {source && (
              <div className="note note-info">
                <Icon name="server" size={16} /> {source}
              </div>
            )}
            {loadingRemote && (
              <div className="note note-info">
                <span className="spinner spinner-sm" /> Fetching receipt for transaction <span className="mono">{param?.slice(0, 16)}…</span>
              </div>
            )}
            {error && (
              <div className="note note-error" role="alert">
                <Icon name="alert" size={16} /> {error}
              </div>
            )}
            <div className="btn-row">
              <button type="button" className="btn btn-primary" onClick={() => verifyText()} disabled={!text.trim()}>
                <Icon name="shield" size={16} /> Verify
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => fileRef.current?.click()}>
                <Icon name="upload" size={16} /> Upload file
              </button>
              <input ref={fileRef} type="file" accept="application/json,.json" hidden onChange={(e) => onFile(e.target.files?.[0])} />
              {text && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    setText('');
                    setReceipt(null);
                    setResult(null);
                    setError('');
                    setSource(null);
                    if (param) navigate('verify');
                  }}
                >
                  Clear
                </button>
              )}
            </div>
          </div>
        </Card>

        <Card title="What a receipt proves">
          <ul className="steps">
            <li>
              <strong>Authenticity.</strong> The report was signed by the organisation's Ed25519 key and hasn't changed since.
            </li>
            <li>
              <strong>Inclusion.</strong> A Merkle path ties the report to one block without exposing the block's other reports.
            </li>
            <li>
              <strong>Immutability.</strong> Signed, hash-linked blocks sit on top of it. Changing the record breaks every link after it.
            </li>
            <li>
              <strong>Public anchoring.</strong> When enabled, the chain's hashes are also written to a public blockchain.
            </li>
          </ul>
        </Card>
      </div>

      {result && receipt && (
        <>
          <div className={`vf-banner vf-${result.verdict} ${done ? 'vf-in' : 'vf-pending'}`} role="status">
            <span className="vf-banner-icon">
              {done ? <Icon name={VERDICT_COPY[result.verdict].icon} size={22} /> : <span className="spinner" />}
            </span>
            <div>
              <strong>
                {done ? (tampered ? `${VERDICT_COPY[result.verdict].title} on the tampered copy` : VERDICT_COPY[result.verdict].title) : 'Verifying…'}
              </strong>
              <p>
                {done
                  ? tampered && result.verdict === 'failed'
                    ? 'The edit was caught. Any change to a signed record breaks at least one cryptographic check.'
                    : VERDICT_COPY[result.verdict].body
                  : 'Re-computing hashes and checking signatures locally.'}
              </p>
            </div>
            {done && (
              <span className="vf-score">
                {passed}/{result.steps.filter((s) => s.status !== 'skip').length}
                <span className="small muted">checks passed</span>
              </span>
            )}
          </div>

          <div className="grid-1-2">
            <Summary receipt={receipt} tampered={tampered} />
            <Card title="Checks" subtitle="Each check is independent. A forged or edited receipt fails at least one.">
              <ol className="vf-steps">
                {result.steps.map((s, i) => (
                  <li key={s.id} className={`vf-step ${i < shown ? `vf-${s.status} vf-shown` : 'vf-waiting'}`}>
                    <span className="vf-step-icon" aria-hidden="true">
                      {i < shown ? <Icon name={STEP_ICON[s.status]} size={14} /> : <span className="spinner spinner-sm" />}
                    </span>
                    <div className="vf-step-body">
                      <div className="vf-step-title">
                        <strong>{s.title}</strong>
                        {i < shown && <span className={`vf-tag vf-tag-${s.status}`}>{s.status === 'skip' ? 'n/a' : s.status}</span>}
                      </div>
                      {i < shown && (
                        <>
                          <div className="mono small vf-detail">{s.detail}</div>
                          <p className="small muted">{s.proves}</p>
                        </>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </Card>
          </div>

          <Card title="Try to tamper with it" subtitle="Edit a copy of this receipt and watch which check catches it. The original is untouched.">
            <div className="vf-tamper">
              <select value={scenario} onChange={(e) => setScenario(e.target.value)} aria-label="Tampering scenario">
                {TAMPER_SCENARIOS.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
              <button type="button" className="btn btn-bad" onClick={() => run(tamper(receipt, scenario), scenario)}>
                <Icon name="alert" size={16} /> Simulate tampering
              </button>
              {tampered && (
                <button type="button" className="btn btn-ghost" onClick={() => run(receipt)}>
                  <Icon name="refresh" size={16} /> Re-verify original
                </button>
              )}
            </div>
          </Card>
        </>
      )}
    </>
  );
}

function Summary({ receipt, tampered }: { receipt: Receipt; tampered: string | null }) {
  const tx = receipt.transaction;
  const p = tx.payload as Record<string, string | number | string[] | undefined>;
  return (
    <Card title={TX_LABEL[tx.type] || tx.type} subtitle={tampered ? 'Showing the original. A tampered copy was verified.' : undefined}>
      {tx.type === 'INDICATOR_SUBMIT' ? (
        <div className="vf-ioc">
          <div className="badges">
            {typeof p.type === 'string' && <TypeChip type={p.type} />}
            {typeof p.severity === 'string' && <SeverityBadge severity={p.severity as Severity} />}
            {typeof p.threatType === 'string' && <span className="chip">{threatLabel(p.threatType)}</span>}
          </div>
          <span className="mono vf-value">{middleTruncate(String(p.value ?? ''), 60)}</span>
        </div>
      ) : tx.type === 'INDICATOR_SUBMIT_SEALED' ? (
        <p className="vf-ioc">
          <span className="mono">🔒 Encrypted contents</span>. The signature and hashes below are verified without decrypting it.
        </p>
      ) : (
        <p className="vf-ioc">
          <span className="mono">{tx.type === 'INDICATOR_VOTE' ? `${p.verdict} vote` : 'revocation'}</span> on indicator{' '}
          <Hash value={String(p.key ?? '')} n={14} label="Indicator key" />
        </p>
      )}
      <dl className="kv">
        <dt>Organisation</dt>
        <dd>
          <strong>{tx.origin?.nodeName}</strong>
        </dd>
        <dt>Analyst</dt>
        <dd>{tx.author?.name || '—'}</dd>
        <dt>Signed at</dt>
        <dd>{dateTime(tx.timestamp)}</dd>
        <dt>Transaction</dt>
        <dd>
          <Hash value={tx.id} n={20} />
        </dd>
        <dt>Block</dt>
        <dd>
          <button type="button" className="link" onClick={() => navigate('ledger', receipt.block.header.index)}>
            #{receipt.block.header.index}
          </button>{' '}
          <span className="muted small">· {receipt.confirmations.length} blocks on top</span>
        </dd>
        <dt>Anchor</dt>
        <dd>{receipt.anchor ? <Hash value={receipt.anchor.txHash} n={16} label="Anchor transaction" /> : <span className="muted">not anchored</span>}</dd>
        <dt>Issued by</dt>
        <dd>
          {receipt.issuedBy?.name} <span className="muted small">· {dateTime(receipt.issuedAt)}</span>
        </dd>
      </dl>
    </Card>
  );
}
