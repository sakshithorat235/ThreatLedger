// Thin client for a ThreatLedger node. Each node is independent, so the
// session (token + user) is stored per node URL.

import type { User } from './types';

export const DEFAULT_NODES: string[] = (
  import.meta.env.VITE_NODES || 'http://localhost:5001,http://localhost:5002,http://localhost:5003'
)
  .split(',')
  .map((s: string) => s.trim().replace(/\/+$/, ''))
  .filter(Boolean);

export interface Session {
  node: string;
  token: string;
  user: User;
}

const SESSION_KEY = 'threatledger.session';

export function loadSession(): Session | null {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    return raw ? (JSON.parse(raw) as Session) : null;
  } catch {
    return null;
  }
}

export function saveSession(session: Session | null) {
  try {
    if (session) localStorage.setItem(SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(SESSION_KEY);
  } catch {
    /* storage unavailable — session lasts for this tab only */
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let current: Session | null = loadSession();

export function setActiveSession(session: Session | null) {
  current = session;
  saveSession(session);
}

export function activeSession() {
  return current;
}

async function request<T>(path: string, init: { method?: string; body?: unknown; node?: string; raw?: boolean } = {}): Promise<T> {
  const node = init.node || current?.node;
  if (!node) throw new ApiError('No node selected.', 0);
  let res: Response;
  try {
    res = await fetch(`${node}/api${path}`, {
      method: init.method || 'GET',
      headers: {
        ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(current?.token && !init.node ? { authorization: `Bearer ${current.token}` } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
  } catch {
    throw new ApiError(`Cannot reach node at ${node}. Is it running?`, 0);
  }
  if (init.raw && res.ok) return res as unknown as T;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && current && !init.node) window.dispatchEvent(new Event('threatledger:unauthorized'));
    throw new ApiError(json.message || `Request failed (${res.status})`, res.status);
  }
  return json as T;
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body: unknown = {}) => request<T>(path, { method: 'POST', body }),

  nodeStatus: (node: string) => request<{ data: import('./types').NodeStatus }>('/node', { node }),
  login: (node: string, email: string, password: string) =>
    request<{ token: string; user: User }>('/auth/login', { node, method: 'POST', body: { email, password } }),
  register: (node: string, name: string, email: string, password: string) =>
    request<{ token: string; user: User }>('/auth/register', { node, method: 'POST', body: { name, email, password } }),

  async download(path: string, filename: string) {
    const res = await request<Response>(path, { raw: true });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  eventsUrl() {
    return current ? `${current.node}/api/events?token=${encodeURIComponent(current.token)}` : null;
  },
};

export function qs(params: Record<string, string | number | undefined | null>) {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') s.set(k, String(v));
  const str = s.toString();
  return str ? `?${str}` : '';
}
