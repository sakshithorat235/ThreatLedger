import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api } from './api';

// ---------------------------------------------------------------------------
// Hash router: #/indicators/abc → ['indicators', 'abc']
// ---------------------------------------------------------------------------

function parseHash() {
  return window.location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
}

export function useRoute() {
  const [route, setRoute] = useState(parseHash);
  useEffect(() => {
    const onChange = () => setRoute(parseHash());
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return route;
}

export function navigate(...parts: (string | number)[]) {
  window.location.hash = `/${parts.map((p) => encodeURIComponent(String(p))).join('/')}`;
}

// ---------------------------------------------------------------------------
// Live updates. `version` bumps whenever the ledger changes so data hooks
// re-fetch without polling.
// ---------------------------------------------------------------------------

export interface LiveState {
  version: number;
  connected: boolean;
  height: number | null;
}

export const LiveContext = createContext<LiveState>({ version: 0, connected: false, height: null });
export const useLive = () => useContext(LiveContext);

export interface LiveEvent {
  type: 'block' | 'chain' | 'peer' | 'mempool' | 'review';
  data: Record<string, unknown>;
}

export function useLiveConnection(enabled: boolean, onEvent: (e: LiveEvent) => void): LiveState {
  const [state, setState] = useState<LiveState>({ version: 0, connected: false, height: null });
  const handler = useRef(onEvent);
  useEffect(() => {
    handler.current = onEvent;
  });

  useEffect(() => {
    if (!enabled) return;
    const url = api.eventsUrl();
    if (!url) return;
    const es = new EventSource(url);
    const bump = (height?: unknown) =>
      setState((s) => ({ ...s, version: s.version + 1, height: typeof height === 'number' ? height : s.height }));

    es.onopen = () => setState((s) => ({ ...s, connected: true }));
    es.onerror = () => setState((s) => ({ ...s, connected: false }));
    es.addEventListener('hello', (e) => {
      const data = JSON.parse((e as MessageEvent).data);
      setState((s) => ({ ...s, connected: true, height: data.height }));
    });
    for (const type of ['block', 'chain', 'peer', 'mempool', 'review'] as const) {
      es.addEventListener(type, (e) => {
        const data = JSON.parse((e as MessageEvent).data);
        bump(type === 'block' ? data.index : type === 'chain' ? data.height : undefined);
        handler.current({ type, data });
      });
    }
    return () => es.close();
  }, [enabled]);

  return state;
}

// ---------------------------------------------------------------------------
// Data fetching that keeps showing the previous result while refreshing.
// ---------------------------------------------------------------------------

export function useApi<T>(path: string | null, { live = true }: { live?: boolean } = {}) {
  const { version } = useLive();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(Boolean(path));
  const [nonce, setNonce] = useState(0);
  const liveVersion = live ? version : 0;

  useEffect(() => {
    if (!path) return;
    let cancelled = false;
    api
      .get<T>(path)
      .then((res) => {
        if (cancelled) return;
        setData(res);
        setError(null);
      })
      .catch((err: Error) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [path, liveVersion, nonce]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, error, loading, reload };
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

export type ToastTone = 'info' | 'success' | 'error';
export interface Toast {
  id: number;
  message: string;
  tone: ToastTone;
}

export const ToastContext = createContext<(message: string, tone?: ToastTone) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function useToastState() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((message: string, tone: ToastTone = 'info') => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-3), { id, message, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500);
  }, []);
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  return { toasts, push, dismiss };
}

// Re-render periodically so relative times ("12s ago") stay fresh.
export function useTicker(ms = 15000) {
  const [, setTick] = useState(0);
  useEffect(() => {
    const id = setInterval(() => setTick((t) => t + 1), ms);
    return () => clearInterval(id);
  }, [ms]);
}

// ---------------------------------------------------------------------------
// Theme: follows the OS by default; the viewer can pin light or dark.
// ---------------------------------------------------------------------------

export type ThemeChoice = 'system' | 'light' | 'dark';
const THEME_KEY = 'threatledger.theme';

function readTheme(): ThemeChoice {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

function applyTheme(choice: ThemeChoice) {
  const root = document.documentElement;
  if (choice === 'system') delete root.dataset.theme;
  else root.dataset.theme = choice;
}

applyTheme(readTheme());

export function useTheme() {
  const [theme, setTheme] = useState<ThemeChoice>(readTheme);
  useEffect(() => {
    applyTheme(theme);
    try {
      if (theme === 'system') localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, theme);
    } catch {
      /* storage unavailable — choice lasts for this page only */
    }
  }, [theme]);
  const cycle = useCallback(() => setTheme((t) => (t === 'system' ? 'light' : t === 'light' ? 'dark' : 'system')), []);
  return { theme, cycle };
}
