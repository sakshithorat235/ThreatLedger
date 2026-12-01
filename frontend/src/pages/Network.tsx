import { useState } from 'react';
import { api } from '../api';
import { useApi, useTicker, useToast } from '../hooks';
import type { NetworkInfo, User } from '../types';
import { Card, ErrorNote, Hash, Icon, PageHeader, ScoreBar, Spinner } from '../components/ui';
import { duration, fmt, timeAgo } from '../lib';
import { AnchoringCard } from '../components/Anchoring';

export default function Network({ user }: { user: User }) {
  const { data, error, loading, reload } = useApi<{ data: NetworkInfo }>('/network');
  const [peerUrl, setPeerUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  useTicker(5000);

  if (!data) return loading ? <Spinner /> : <ErrorNote message={error || 'Could not load network'} />;
  const { self, peers, organisations, lastSync } = data.data;
  const online = peers.filter((p) => p.status === 'online').length;

  async function addPeer() {
    setBusy(true);
    try {
      const res = await api.post<{ message: string }>('/network/peers', { url: peerUrl });
      toast(res.message, 'success');
      setPeerUrl('');
      reload();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title="Network" subtitle="Peer nodes this node gossips with, and how each organisation contributes to the shared ledger." />

      <div className="grid-1-2">
        <Card title="This node" subtitle="Identity derived from its Ed25519 public key">
          <div className="node-self">
            <span className="org-avatar lg">{self.name.slice(0, 2).toUpperCase()}</span>
            <div>
              <strong>{self.name}</strong>
              <div className="mono small muted">{self.url}</div>
            </div>
          </div>
          <dl className="kv">
            <dt>Node ID</dt>
            <dd className="mono">{self.nodeId}</dd>
            <dt>Chain height</dt>
            <dd>#{fmt(self.height)}</dd>
            <dt>Tip hash</dt>
            <dd>
              <Hash value={self.tipHash} n={24} />
            </dd>
            <dt>Mempool</dt>
            <dd>{self.pending} pending</dd>
            <dt>Uptime</dt>
            <dd>{duration(self.uptimeMs)}</dd>
            <dt>Public key</dt>
            <dd>
              <Hash value={self.publicKey.replace(/-----[A-Z ]+-----|\s/g, '')} n={24} label="Public key" />
            </dd>
          </dl>
        </Card>

        <Card
          title="Peers"
          subtitle={`${online} of ${peers.length} online${lastSync ? ` · last chain sync from ${lastSync.url.replace(/^https?:\/\//, '')} ${timeAgo(lastSync.at)}` : ''}`}
          className="table-card"
        >
          {peers.length ? (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Organisation</th>
                    <th>Status</th>
                    <th>Chain</th>
                    <th>Latency</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {peers.map((p) => {
                    const inSync = p.tipHash === self.tipHash;
                    return (
                      <tr key={p.url}>
                        <td>
                          <strong>{p.name || 'Unknown node'}</strong>
                          <div className="mono small muted">{p.url}</div>
                        </td>
                        <td>
                          <span className="status-line">
                            <span className={`dot dot-${p.status}`} /> {p.status}
                          </span>
                        </td>
                        <td>
                          #{p.height}{' '}
                          {p.status === 'online' && (
                            <span className={`small ${inSync ? 'text-good' : 'muted'}`}>
                              {inSync ? '· in sync' : p.height > self.height ? '· ahead' : p.height < self.height ? '· behind' : '· fork'}
                            </span>
                          )}
                        </td>
                        <td>{p.latencyMs !== null ? `${p.latencyMs} ms` : '—'}</td>
                        <td className="muted">{timeAgo(p.lastSeen)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted small pad">No peers yet. This node is running alone.</p>
          )}
          {user.role === 'admin' && (
            <form
              className="inline-form pad"
              onSubmit={(e) => {
                e.preventDefault();
                addPeer();
              }}
            >
              <input value={peerUrl} onChange={(e) => setPeerUrl(e.target.value)} placeholder="http://partner-node.example:5001" aria-label="Peer URL" />
              <button type="submit" className="btn btn-ghost" disabled={busy || !peerUrl}>
                <Icon name="link" size={16} /> Connect peer
              </button>
            </form>
          )}
        </Card>
      </div>

      <Card title="Organisations" subtitle="Reputation is earned when other organisations confirm what you share, and lost when they dispute it. It sets how much your votes count (×0.2 to ×1.5)." className="table-card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Organisation</th>
                <th>Reputation</th>
                <th className="num" title="How much this organisation's confirm/dispute votes count (1.0 = new organisation)">Vote weight</th>
                <th className="num">Reported</th>
                <th className="num">Verified</th>
                <th className="num">Confirmations</th>
                <th className="num">Disputes</th>
                <th className="num">Votes cast</th>
                <th className="num">Blocks sealed</th>
              </tr>
            </thead>
            <tbody>
              {organisations.map((o) => (
                <tr key={o.nodeId}>
                  <td>
                    <div className="org-cell">
                      <span className="org-avatar sm">{o.name.slice(0, 2).toUpperCase()}</span>
                      <div>
                        <strong>{o.name}</strong>
                        {o.nodeId === self.nodeId && <span className="chip chip-you">you</span>}
                        <div className="mono small muted">{o.nodeId}</div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <ScoreBar score={o.reputation} />
                  </td>
                  <td className="num mono">×{(o.voteWeight ?? 1).toFixed(1)}</td>
                  <td className="num">{o.submissions}</td>
                  <td className="num">{o.verified}</td>
                  <td className="num text-good">{o.confirmationsReceived}</td>
                  <td className="num text-bad">{o.disputesReceived}</td>
                  <td className="num">{o.votesCast}</td>
                  <td className="num">{o.blocks}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <AnchoringCard isAdmin={user.role === 'admin'} />

      <Card title="How consensus works">
        <div className="explain-grid">
          <div>
            <Icon name="key" />
            <strong>Proof of authority</strong>
            <p className="small muted">
              Each organisation seals only its own signed transactions into blocks. A block or transaction with a bad signature is rejected by every peer.
            </p>
          </div>
          <div>
            <Icon name="network" />
            <strong>Gossip &amp; discovery</strong>
            <p className="small muted">New blocks are pushed to all peers. Heartbeats exchange peer lists, so nodes discover each other without a central registry.</p>
          </div>
          <div>
            <Icon name="blocks" />
            <strong>Fork resolution</strong>
            <p className="small muted">
              If two nodes seal at once, the longest valid chain wins, and ties go to the lowest tip hash. Transactions from the losing branch are re-queued, never lost.
            </p>
          </div>
          <div>
            <Icon name="refresh" />
            <strong>Self-healing</strong>
            <p className="small muted">A node that was offline downloads and fully re-verifies the chain from peers, then rebuilds its indicator view from it.</p>
          </div>
        </div>
      </Card>
    </>
  );
}
