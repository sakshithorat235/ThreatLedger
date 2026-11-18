import { useEffect, useState } from 'react';
import { api, DEFAULT_NODES, type Session } from '../api';
import type { NodeStatus } from '../types';
import { Icon, Logo } from '../components/ui';

type Mode = 'login' | 'register';

const DEMO: Record<string, string> = {
  'http://localhost:5001': 'priya@northwind.test',
  'http://localhost:5002': 'marcus@contoso-cert.test',
  'http://localhost:5003': 'elena@fabrikam-isac.test',
};

export default function AuthPage({ onSignedIn, initialNode }: { onSignedIn: (s: Session) => void; initialNode?: string }) {
  const [nodes, setNodes] = useState<string[]>(() => [...new Set([...(initialNode ? [initialNode] : []), ...DEFAULT_NODES])]);
  const [node, setNode] = useState(initialNode || DEFAULT_NODES[0]);
  const [status, setStatus] = useState<Record<string, NodeStatus | null | undefined>>({});
  const [customUrl, setCustomUrl] = useState('');
  const [mode, setMode] = useState<Mode>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    const probe = () =>
      nodes.forEach((n) =>
        api
          .nodeStatus(n)
          .then((res) => !cancelled && setStatus((s) => ({ ...s, [n]: res.data })))
          .catch(() => !cancelled && setStatus((s) => ({ ...s, [n]: null }))),
      );
    probe();
    const id = setInterval(probe, 5000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [nodes]);

  function addNode() {
    const url = customUrl.trim().replace(/\/+$/, '');
    if (!/^https?:\/\/\S+$/i.test(url)) {
      setError('Enter a node URL such as http://localhost:5004');
      return;
    }
    setNodes((n) => [...new Set([...n, url])]);
    setNode(url);
    setCustomUrl('');
    setError('');
  }

  async function submit() {
    setError('');
    if (mode === 'register' && !name.trim()) return setError('Please enter your name.');
    if (!email.trim() || !password) return setError('Email and password are required.');
    if (mode === 'register' && password.length < 8) return setError('Password must be at least 8 characters.');
    setBusy(true);
    try {
      const res = mode === 'login' ? await api.login(node, email, password) : await api.register(node, name, email, password);
      onSignedIn({ node, token: res.token, user: res.user });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const selected = status[node];

  return (
    <div className="auth">
      <section className="auth-hero">
        <div className="brand brand-lg">
          <Logo size={40} />
          <span>ThreatLedger</span>
        </div>
        <h1>Decentralised cyber threat intelligence, shared on a ledger every member can verify.</h1>
        <ul className="auth-points">
          <li>
            <Icon name="key" />
            <div>
              <strong>Signed at the source</strong>
              <p>Every indicator is signed with its organisation's Ed25519 node key. Nobody can forge or alter a report.</p>
            </div>
          </li>
          <li>
            <Icon name="blocks" />
            <div>
              <strong>Hash-chained ledger</strong>
              <p>Reports are sealed into Merkle-rooted blocks and replicated to every peer. Tampering breaks the chain.</p>
            </div>
          </li>
          <li>
            <Icon name="network" />
            <div>
              <strong>No central server</strong>
              <p>Each organisation runs its own node. Peers gossip blocks, resolve forks and catch up after outages.</p>
            </div>
          </li>
          <li>
            <Icon name="check" />
            <div>
              <strong>Trust earned by consensus</strong>
              <p>Other organisations confirm or dispute indicators, which drives trust scores and contributor reputation.</p>
            </div>
          </li>
        </ul>
      </section>

      <section className="auth-panel">
        <div className="auth-card">
          <h2>Connect to your node</h2>
          <p className="muted small">Each organisation signs in on its own node. Accounts are local to that node.</p>

          <div className="node-picker" role="radiogroup" aria-label="Node">
            {nodes.map((n) => {
              const s = status[n];
              return (
                <button
                  key={n}
                  type="button"
                  role="radio"
                  aria-checked={node === n}
                  className={`node-option ${node === n ? 'selected' : ''}`}
                  onClick={() => setNode(n)}
                >
                  <span className={`dot ${s ? 'dot-online' : s === null ? 'dot-offline' : 'dot-unknown'}`} />
                  <span className="node-option-main">
                    <strong>{s?.name || (s === null ? 'Offline' : 'Checking…')}</strong>
                    <span className="mono small muted">{n.replace(/^https?:\/\//, '')}</span>
                  </span>
                  {s && <span className="small muted">#{s.height} · {s.peersOnline} peers</span>}
                </button>
              );
            })}
          </div>
          <div className="inline-form">
            <input
              value={customUrl}
              onChange={(e) => setCustomUrl(e.target.value)}
              placeholder="Add another node URL"
              aria-label="Node URL"
              onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addNode())}
            />
            <button type="button" className="btn btn-ghost" onClick={addNode}>
              Add
            </button>
          </div>

          <div className="tabs" role="tablist">
            {(['login', 'register'] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={mode === m}
                className={`tab ${mode === m ? 'active' : ''}`}
                onClick={() => {
                  setMode(m);
                  setError('');
                }}
              >
                {m === 'login' ? 'Sign in' : 'Create account'}
              </button>
            ))}
          </div>

          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            {mode === 'register' && (
              <label className="field">
                <span>Full name</span>
                <input value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />
              </label>
            )}
            <label className="field">
              <span>Work email</span>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" />
            </label>
            <label className="field">
              <span>Password</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              />
            </label>
            {error && <div className="note note-error">{error}</div>}
            <button type="submit" className="btn btn-primary btn-block" disabled={busy || selected === null}>
              {busy ? 'Connecting…' : mode === 'login' ? `Sign in to ${selected?.name || 'node'}` : `Join ${selected?.name || 'node'}`}
            </button>
          </form>

          {DEMO[node] && mode === 'login' && (
            <button
              type="button"
              className="demo-hint"
              onClick={() => {
                setEmail(DEMO[node]);
                setPassword('threatledger');
              }}
            >
              Demo data seeded? Use <span className="mono">{DEMO[node]}</span> / <span className="mono">threatledger</span>
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
