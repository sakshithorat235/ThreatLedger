import { useState } from 'react';
import { api } from '../api';
import { navigate } from '../hooks';
import type { LookupResult } from '../types';
import { Card, Empty, Icon, PageHeader, ScoreBar, SeverityBadge, StatusBadge, TypeChip } from '../components/ui';
import { middleTruncate, threatLabel } from '../lib';

const SAMPLE = `Nov 18 03:12:44 fw01 DENY src=10.0.4.17 dst=198.51.100.23 dport=443
Nov 18 03:12:51 proxy GET hxxp://files-share-docs[.]example/invoice.zip
Nov 18 03:13:02 dns query cdn-update-service.example.net
Nov 18 03:13:09 edr hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Nov 18 03:14:30 fw01 ALLOW src=10.0.4.17 dst=192.0.2.10 dport=53`;

// Pull plausible IOCs out of free text such as log lines or emails.
function extractCandidates(text: string) {
  return text
    .split(/[\s,;"'<>()|]+/)
    .map((t) => t.replace(/^[a-z_-]+=/i, '').replace(/[.:]+$/, ''))
    .filter((t) => t.length > 3);
}

export default function Lookup() {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<LookupResult | null>(null);
  const [onlyMatches, setOnlyMatches] = useState(true);

  async function check() {
    setError('');
    const values = extractCandidates(text);
    if (!values.length) return setError('Paste some indicators or log lines first.');
    setBusy(true);
    try {
      setResult(await api.post<LookupResult>('/indicators/lookup', { values }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const rows = result?.results.filter((r) => r.type && (!onlyMatches || r.match)) || [];

  return (
    <>
      <PageHeader
        title="IOC lookup"
        subtitle="Paste raw logs, an email, or a list of observables to check them against the shared ledger."
      />
      <div className="grid-2-1">
        <Card>
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              check();
            }}
          >
            <textarea className="mono" rows={9} value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste anything: firewall logs, proxy logs, email headers, IOC lists…" />
            {error && <div className="note note-error">{error}</div>}
            <div className="btn-row">
              <button type="submit" className="btn btn-primary" disabled={busy}>
                <Icon name="search" size={16} /> {busy ? 'Checking…' : 'Check against ledger'}
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => setText(SAMPLE)}>
                Load sample logs
              </button>
            </div>
          </form>
        </Card>
        <Card title="How matching works">
          <ul className="steps">
            <li>Observables are extracted from the text, refanged and normalised.</li>
            <li>Each is hashed to its indicator key and looked up locally. Nothing leaves your node.</li>
            <li>Matches include indicators shared by any organisation on the network.</li>
          </ul>
        </Card>
      </div>

      {result && (
        <>
          <div className="stats-grid stats-3">
            <div className="stat">
              <div className="stat-label">Observables checked</div>
              <div className="stat-value">{result.checked - result.invalid}</div>
            </div>
            <div className={`stat ${result.matched ? 'stat-critical' : 'stat-good'}`}>
              <div className="stat-label">Known threats</div>
              <div className="stat-value">{result.matched}</div>
              {!!result.expired && <div className="small muted">+{result.expired} expired</div>}
            </div>
            <div className="stat">
              <div className="stat-label">Ignored tokens</div>
              <div className="stat-value">{result.invalid}</div>
            </div>
          </div>
          <Card
            title={result.matched ? `${result.matched} known ${result.matched === 1 ? 'threat' : 'threats'} found` : 'No known threats found'}
            actions={
              <label className="toggle">
                <input type="checkbox" checked={onlyMatches} onChange={(e) => setOnlyMatches(e.target.checked)} /> Only matches
              </label>
            }
            className="table-card"
          >
            {rows.length ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Observable</th>
                      <th>Verdict</th>
                      <th>Severity</th>
                      <th>Category</th>
                      <th>Trust</th>
                      <th>Reported by</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => (
                      <tr key={r.input} className={r.match ? 'clickable row-hit' : ''} onClick={() => r.match && navigate('indicators', r.match.key)}>
                        <td>
                          <div className="ioc-cell">
                            <TypeChip type={r.type!} />
                            <span className="mono ioc">{middleTruncate(r.value || r.input, 48)}</span>
                          </div>
                        </td>
                        <td>{r.match ? <StatusBadge status={r.match.status} /> : <span className="muted">Not on ledger</span>}</td>
                        <td>{r.match && <SeverityBadge severity={r.match.severity} />}</td>
                        <td>{r.match && threatLabel(r.match.threatType)}</td>
                        <td>{r.match && <ScoreBar score={r.match.score} />}</td>
                        <td className="nowrap">
                          {r.match && (
                            <>
                              {r.match.origin.nodeName}
                              {r.match.reporters > 1 && <span className="muted"> +{r.match.reporters - 1}</span>}
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty icon="check" title="Nothing to show">
                {onlyMatches ? 'None of the observables are on the ledger.' : 'No observables were recognised.'}
              </Empty>
            )}
          </Card>
        </>
      )}
    </>
  );
}
