import { useState } from 'react';
import { api } from '../api';
import { useApi, useToast } from '../hooks';
import type { User } from '../types';
import { Card, Empty, ErrorNote, Icon, PageHeader, Spinner } from '../components/ui';
import { dateTime, timeAgo } from '../lib';
import './Reviews.css';

type Role = User['role'];

interface NodeUser {
  id: string;
  name: string;
  email: string;
  role: Role;
  createdAt: string;
  isYou: boolean;
  submissions: { pending: number; approved: number; rejected: number };
}

const ROLES: { id: Role; label: string; icon: string; description: string }[] = [
  { id: 'analyst', label: 'Analyst', icon: 'search', description: 'Submits indicators. Every submission waits in the review queue before it is published.' },
  { id: 'reviewer', label: 'Reviewer', icon: 'check', description: 'Approves or rejects analyst submissions. Their own submissions are signed onto the ledger directly.' },
  { id: 'admin', label: 'Admin', icon: 'key', description: 'Everything a reviewer can do, plus managing users and connecting peer nodes.' },
];

export default function Users({ user }: { user: User }) {
  const isAdmin = user.role === 'admin';
  const { data, error, loading, reload } = useApi<{ data: NodeUser[] }>(isAdmin ? '/users' : null, { live: false });
  const [busyId, setBusyId] = useState<string | null>(null);
  const toast = useToast();

  if (!isAdmin) {
    return (
      <>
        <PageHeader title="Users" />
        <div className="card">
          <Empty icon="lock" title="Admins only">
            Ask an admin on this node if you need a different role.
          </Empty>
        </div>
      </>
    );
  }

  async function changeRole(u: NodeUser, role: Role) {
    if (role === u.role) return;
    setBusyId(u.id);
    try {
      const res = await api.post<{ message: string }>(`/users/${u.id}/role`, { role });
      toast(res.message, 'success');
      reload();
    } catch (err) {
      toast((err as Error).message, 'error');
    } finally {
      setBusyId(null);
    }
  }

  const users = data?.data || [];
  const admins = users.filter((u) => u.role === 'admin').length;

  return (
    <>
      <PageHeader
        title="Users"
        subtitle="Accounts on this node. Roles decide who can publish to the shared ledger. Changes apply immediately."
      />
      {error && <ErrorNote message={error} />}

      <Card className="table-card">
        {!data && loading ? (
          <Spinner label="Loading users" />
        ) : users.length ? (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Submissions</th>
                  <th>Joined</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const lastAdmin = u.role === 'admin' && admins <= 1;
                  const locked = u.isYou || lastAdmin;
                  return (
                    <tr key={u.id}>
                      <td>
                        <div className="org-cell">
                          <span className="org-avatar sm">{u.name.slice(0, 1).toUpperCase()}</span>
                          <div>
                            <strong>{u.name}</strong>
                            {u.isYou && <span className="chip chip-you">you</span>}
                            <div className="small muted">{u.email}</div>
                          </div>
                        </div>
                      </td>
                      <td>
                        <select
                          className="role-select"
                          value={u.role}
                          disabled={locked || busyId === u.id}
                          onChange={(e) => changeRole(u, e.target.value as Role)}
                          aria-label={`Role for ${u.name}`}
                          title={u.isYou ? 'You cannot change your own role' : lastAdmin ? 'A node must keep at least one admin' : undefined}
                        >
                          {ROLES.map((r) => (
                            <option key={r.id} value={r.id}>
                              {r.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <span className="counts small">
                          <span title="Pending review">
                            <Icon name="clock" size={12} /> {u.submissions.pending}
                          </span>
                          <span className="text-good" title="Approved">
                            <Icon name="check" size={12} /> {u.submissions.approved}
                          </span>
                          <span className="text-bad" title="Rejected">
                            <Icon name="x" size={12} /> {u.submissions.rejected}
                          </span>
                        </span>
                      </td>
                      <td className="muted nowrap" title={dateTime(Date.parse(u.createdAt))}>
                        {timeAgo(Date.parse(u.createdAt))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty icon="users" title="No users yet" />
        )}
      </Card>

      <Card title="Roles">
        <div className="role-legend">
          {ROLES.map((r) => (
            <div key={r.id}>
              <strong>
                <Icon name={r.icon} size={16} /> {r.label}
              </strong>
              <p className="small muted">{r.description}</p>
            </div>
          ))}
        </div>
      </Card>
    </>
  );
}
