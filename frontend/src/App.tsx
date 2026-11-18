import { useCallback, useEffect, useState } from 'react';
import { activeSession, api, setActiveSession, type Session } from './api';
import { LiveContext, ToastContext, navigate, useLiveConnection, useRoute, useToastState, type LiveEvent } from './hooks';
import { Icon, Logo } from './components/ui';
import AuthPage from './pages/Auth';
import Dashboard from './pages/Dashboard';
import Indicators from './pages/Indicators';
import Submit from './pages/Submit';
import Lookup from './pages/Lookup';
import Ledger from './pages/Ledger';
import Network from './pages/Network';

const NAV = [
  { id: 'dashboard', label: 'Overview', icon: 'grid' },
  { id: 'indicators', label: 'Indicators', icon: 'list' },
  { id: 'submit', label: 'Share intel', icon: 'plus' },
  { id: 'lookup', label: 'IOC lookup', icon: 'search' },
  { id: 'ledger', label: 'Ledger', icon: 'blocks' },
  { id: 'network', label: 'Network', icon: 'network' },
];

export default function App() {
  const [session, setSession] = useState<Session | null>(activeSession);
  const { toasts, push, dismiss } = useToastState();
  const [nodeName, setNodeName] = useState('');
  const route = useRoute();
  const page = NAV.some((n) => n.id === route[0]) ? route[0] : 'dashboard';

  const signOut = useCallback(() => {
    setActiveSession(null);
    setSession(null);
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      push('Your session expired. Please sign in again.', 'error');
      signOut();
    };
    window.addEventListener('threatledger:unauthorized', onUnauthorized);
    return () => window.removeEventListener('threatledger:unauthorized', onUnauthorized);
  }, [push, signOut]);

  useEffect(() => {
    if (!session) return;
    api
      .nodeStatus(session.node)
      .then((r) => setNodeName(r.data.name))
      .catch(() => setNodeName(session.node));
  }, [session]);

  const onEvent = useCallback(
    (e: LiveEvent) => {
      if (e.type === 'block' && e.data.source === 'peer') {
        const v = e.data.validator as { name?: string } | null;
        push(`Block #${e.data.index} received from ${v?.name || 'a peer'} · ${e.data.txCount} tx`);
      } else if (e.type === 'chain') {
        push(`Switched to the network's longest chain (height #${e.data.height})`);
      } else if (e.type === 'peer') {
        push(`${e.data.name || e.data.url} is now ${e.data.status}`, e.data.status === 'online' ? 'success' : 'error');
      }
    },
    [push],
  );
  const live = useLiveConnection(Boolean(session), onEvent);

  if (!session) {
    return (
      <ToastContext.Provider value={push}>
        <AuthPage
          initialNode={activeSession()?.node}
          onSignedIn={(s) => {
            setActiveSession(s);
            setSession(s);
            if (!window.location.hash) navigate('dashboard');
          }}
        />
        <Toasts toasts={toasts} dismiss={dismiss} />
      </ToastContext.Provider>
    );
  }

  return (
    <ToastContext.Provider value={push}>
      <LiveContext.Provider value={live}>
        <div className="shell">
          <aside className="sidebar">
            <a className="brand" href="#/dashboard">
              <Logo />
              <span>ThreatLedger</span>
            </a>
            <nav className="nav" aria-label="Main">
              {NAV.map((n) => (
                <a key={n.id} href={`#/${n.id}`} className={`nav-item ${page === n.id ? 'active' : ''}`} aria-current={page === n.id ? 'page' : undefined}>
                  <Icon name={n.icon} />
                  <span>{n.label}</span>
                </a>
              ))}
            </nav>
            <div className="sidebar-foot">
              <div className="node-card">
                <div className="node-card-head">
                  <span className={`dot ${live.connected ? 'dot-online pulse' : 'dot-offline'}`} />
                  <span className="small">{live.connected ? 'Live' : 'Reconnecting…'}</span>
                  {live.height !== null && <span className="small muted node-height">#{live.height}</span>}
                </div>
                <strong className="node-name">{nodeName || '…'}</strong>
                <span className="mono small muted">{session.node.replace(/^https?:\/\//, '')}</span>
              </div>
              <div className="user-row">
                <span className="org-avatar sm">{session.user.name.slice(0, 1).toUpperCase()}</span>
                <div className="user-meta">
                  <strong>{session.user.name}</strong>
                  <span className="small muted">{session.user.role}</span>
                </div>
                <button type="button" className="icon-btn" onClick={signOut} title="Sign out" aria-label="Sign out">
                  <Icon name="logout" />
                </button>
              </div>
            </div>
          </aside>
          <main className="main" key={session.node}>
            {page === 'dashboard' && <Dashboard nodeName={nodeName} />}
            {page === 'indicators' && <Indicators param={route[1]} />}
            {page === 'submit' && <Submit />}
            {page === 'lookup' && <Lookup />}
            {page === 'ledger' && <Ledger param={route[1]} />}
            {page === 'network' && <Network user={session.user} />}
          </main>
        </div>
        <Toasts toasts={toasts} dismiss={dismiss} />
      </LiveContext.Provider>
    </ToastContext.Provider>
  );
}

function Toasts({ toasts, dismiss }: { toasts: { id: number; message: string; tone: string }[]; dismiss: (id: number) => void }) {
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast-${t.tone}`}>
          <Icon name={t.tone === 'error' ? 'alert' : t.tone === 'success' ? 'check' : 'blocks'} size={16} />
          <span>{t.message}</span>
          <button type="button" className="icon-btn" onClick={() => dismiss(t.id)} aria-label="Dismiss">
            <Icon name="x" size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
