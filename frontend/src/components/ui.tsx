import { useEffect, useState, type ReactNode } from 'react';
import type { Severity, Status, Tlp } from '../types';
import { IOC_LABELS, copy, shortHash } from '../lib';

// ---------------------------------------------------------------------------
// Icons (inline, stroke-based, 24px grid)
// ---------------------------------------------------------------------------

const PATHS: Record<string, string> = {
  shield: 'M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z',
  grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  plus: 'M12 5v14M5 12h14',
  search: 'M11 18a7 7 0 100-14 7 7 0 000 14zM21 21l-4.3-4.3',
  blocks: 'M3 7l9-4 9 4-9 4-9-4zM3 12l9 4 9-4M3 17l9 4 9-4',
  network: 'M12 5a2 2 0 100-4 2 2 0 000 4zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 5v6M12 11l-6 7M12 11l6 7',
  logout: 'M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3M10 17l5-5-5-5M15 12H3',
  check: 'M5 12l5 5 9-11',
  x: 'M6 6l12 12M18 6L6 18',
  alert: 'M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z',
  copy: 'M9 9h10v10H9zM5 15V5h10',
  download: 'M12 3v12M7 10l5 5 5-5M5 21h14',
  lock: 'M6 11h12v10H6zM8 11V7a4 4 0 018 0v4',
  thumbsUp: 'M7 10v11H4V10h3zM7 10l4-7a2 2 0 012 2v4h6a2 2 0 012 2.3l-1.4 8A2 2 0 0117.6 21H7',
  thumbsDown: 'M17 14V3h3v11h-3zM17 14l-4 7a2 2 0 01-2-2v-4H5a2 2 0 01-2-2.3l1.4-8A2 2 0 016.4 3H17',
  link: 'M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1',
  refresh: 'M20 11a8 8 0 10-2.3 5.7M20 4v7h-7',
  key: 'M15 7a4 4 0 11-3.9 5H7v3H4v-3H3v-3h8.1A4 4 0 0115 7z',
  clock: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2',
  upload: 'M12 21V9M7 14l5-5 5 5M5 3h14',
  ban: 'M12 21a9 9 0 100-18 9 9 0 000 18zM5.6 5.6l12.8 12.8',
  server: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01',
  arrowRight: 'M5 12h14M13 6l6 6-6 6',
  chevronLeft: 'M15 6l-6 6 6 6',
  chevronRight: 'M9 6l6 6-6 6',
  sun: 'M12 17a5 5 0 100-10 5 5 0 000 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z',
  monitor: 'M3 4h18v12H3zM8 20h8M12 16v4',
  users: 'M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM22 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8',
  inbox: 'M22 12h-6l-2 3h-4l-2-3H2M5.5 5.1L2 12v6a2 2 0 002 2h16a2 2 0 002-2v-6l-3.5-6.9A2 2 0 0016.8 4H7.2a2 2 0 00-1.7 1.1z',
};

export function Icon({ name, size = 18, className }: { name: keyof typeof PATHS | string; size?: number; className?: string }) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={PATHS[name] || ''} />
    </svg>
  );
}

export function ThemeToggle({ theme, onCycle }: { theme: 'system' | 'light' | 'dark'; onCycle: () => void }) {
  const label = theme === 'system' ? 'Theme: follows system' : theme === 'light' ? 'Theme: light' : 'Theme: dark';
  return (
    <button type="button" className="icon-btn" onClick={onCycle} title={`${label} (click to change)`} aria-label={label}>
      <Icon name={theme === 'system' ? 'monitor' : theme === 'light' ? 'sun' : 'moon'} />
    </button>
  );
}

export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <defs>
        <linearGradient id="tl-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#3987e5" />
          <stop offset="1" stopColor="#1baf7a" />
        </linearGradient>
      </defs>
      <path d="M16 2l12 4.5v9c0 7-5.1 12.6-12 14.5C9.1 28.1 4 22.5 4 15.5v-9L16 2z" fill="url(#tl-g)" />
      <path d="M10 12h5v5h-5zM17 15h5v5h-5zM13 19h4" fill="none" stroke="#0b0f15" strokeWidth="2" strokeLinejoin="round" />
      <path d="M15 14.5h2" stroke="#0b0f15" strokeWidth="2" />
    </svg>
  );
}

// ---------------------------------------------------------------------------
// Badges
// ---------------------------------------------------------------------------

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`badge sev sev-${severity.toLowerCase()}`}>
      <span className="sev-dot" aria-hidden="true" />
      {severity}
    </span>
  );
}

export function TlpBadge({ tlp }: { tlp: Tlp }) {
  return <span className={`tlp tlp-${tlp.toLowerCase()}`}>TLP:{tlp}</span>;
}

const STATUS_META: Record<Status, { icon: string; label: string }> = {
  verified: { icon: 'check', label: 'Verified' },
  active: { icon: 'shield', label: 'Active' },
  disputed: { icon: 'alert', label: 'Disputed' },
  revoked: { icon: 'ban', label: 'Revoked' },
  expired: { icon: 'clock', label: 'Expired' },
};

export function StatusBadge({ status }: { status: Status }) {
  const meta = STATUS_META[status] || STATUS_META.active;
  return (
    <span className={`badge status status-${status}`}>
      <Icon name={meta.icon} size={13} />
      {meta.label}
    </span>
  );
}

export function TypeChip({ type }: { type: string }) {
  return <span className="chip">{IOC_LABELS[type] || type}</span>;
}

export function ScoreBar({ score }: { score: number }) {
  const tone = score >= 80 ? 'high' : score >= 55 ? 'mid' : 'low';
  return (
    <span className="score" title={`Network trust score ${score}/100`}>
      <span className="score-track">
        <span className={`score-fill score-${tone}`} style={{ width: `${score}%` }} />
      </span>
      <span className="score-num">{score}</span>
    </span>
  );
}

export function Hash({ value, n = 12, label }: { value: string | null | undefined; n?: number; label?: string }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="mono muted">—</span>;
  return (
    <button
      type="button"
      className="hash"
      title={`${label ? `${label}: ` : ''}${value} (click to copy)`}
      onClick={(e) => {
        e.stopPropagation();
        copy(value);
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }}
    >
      <span className="mono">{shortHash(value, n)}</span>
      <Icon name={copied ? 'check' : 'copy'} size={12} />
    </button>
  );
}

// ---------------------------------------------------------------------------
// Layout primitives
// ---------------------------------------------------------------------------

export function Card({
  title,
  subtitle,
  actions,
  children,
  className = '',
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <div>
            {title && <h2 className="card-title">{title}</h2>}
            {subtitle && <p className="card-sub">{subtitle}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="page-sub">{subtitle}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: 'critical' | 'good' | 'warn' }) {
  return (
    <div className={`stat ${tone ? `stat-${tone}` : ''}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function Empty({ icon = 'search', title, children }: { icon?: string; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <Icon name={icon} size={28} />
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

export function Spinner({ label = 'Loading' }: { label?: string }) {
  return (
    <div className="spinner-wrap" role="status">
      <span className="spinner" />
      <span>{label}…</span>
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <div className="note note-error" role="alert">
      <Icon name="alert" size={16} /> {message}
    </div>
  );
}

export function Drawer({ open, onClose, children, label }: { open: boolean; onClose: () => void; children: ReactNode; label: string }) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={label} onClick={(e) => e.stopPropagation()}>
        <button type="button" className="icon-btn drawer-close" onClick={onClose} aria-label="Close">
          <Icon name="x" />
        </button>
        {children}
      </aside>
    </div>
  );
}

export function Pager({ page, pages, onPage }: { page: number; pages: number; onPage: (p: number) => void }) {
  if (pages <= 1) return null;
  return (
    <nav className="pager" aria-label="Pagination">
      <button type="button" className="btn btn-ghost btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
        <Icon name="chevronLeft" size={14} /> Prev
      </button>
      <span className="muted">
        Page {page} of {pages}
      </span>
      <button type="button" className="btn btn-ghost btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Next <Icon name="chevronRight" size={14} />
      </button>
    </nav>
  );
}

export function Check({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className={`check ${ok ? 'check-ok' : 'check-bad'}`}>
      <Icon name={ok ? 'check' : 'x'} size={14} /> {label}
    </span>
  );
}
