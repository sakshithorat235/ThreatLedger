// Formatting helpers and client-side IOC detection (mirrors the backend so
// analysts get instant feedback while typing).

export function timeAgo(ts: number | null | undefined) {
  if (!ts) return '—';
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

// "in 12d", "in 5h", or "3d ago" once the time has passed.
export function timeUntil(ts: number | null | undefined) {
  if (!ts) return '—';
  const ms = ts - Date.now();
  if (ms <= 0) return timeAgo(ts);
  const h = Math.round(ms / 3_600_000);
  if (h < 48) return `in ${Math.max(h, 1)}h`;
  return `in ${Math.round(h / 24)}d`;
}

export function dateTime(ts: number | null | undefined) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

export function duration(ms: number) {
  const s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m`;
  return `${s}s`;
}

export function shortHash(h: string | null | undefined, n = 10) {
  if (!h) return '—';
  return h.length > n ? `${h.slice(0, n)}…` : h;
}

export function middleTruncate(s: string, max = 48) {
  if (s.length <= max) return s;
  const half = Math.floor((max - 1) / 2);
  return `${s.slice(0, half)}…${s.slice(-half)}`;
}

export function fmt(n: number) {
  return new Intl.NumberFormat().format(n);
}

export const IOC_LABELS: Record<string, string> = {
  sealed: 'Encrypted',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  domain: 'Domain',
  url: 'URL',
  email: 'Email',
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  cve: 'CVE',
};

export const THREAT_TYPES: { value: string; label: string }[] = [
  { value: 'malware', label: 'Malware' },
  { value: 'phishing', label: 'Phishing' },
  { value: 'c2', label: 'Command & control' },
  { value: 'ransomware', label: 'Ransomware' },
  { value: 'botnet', label: 'Botnet' },
  { value: 'exploit', label: 'Exploit / vulnerability' },
  { value: 'scanner', label: 'Scanning / recon' },
  { value: 'spam', label: 'Spam' },
  { value: 'apt', label: 'APT activity' },
  { value: 'other', label: 'Other' },
];

export const threatLabel = (t: string) => THREAT_TYPES.find((x) => x.value === t)?.label || t;

export const TLP_INFO: Record<string, string> = {
  CLEAR: 'No restriction. May be shared publicly.',
  GREEN: 'Shared with the whole network and its community.',
  AMBER: 'Shared with network members on a need-to-know basis.',
  RED: 'Stays on this node only. Never written to the ledger.',
};

export function refang(raw: string) {
  return raw
    .trim()
    .replace(/^hxxp(s?):\/\//i, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]|\[at\]|\(at\)/gi, '@');
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function detectType(raw: string): string | null {
  const v = refang(raw);
  if (!v) return null;
  if (IPV4.test(v)) return 'ipv4';
  if (v.includes(':') && /^[0-9a-f:.]+$/i.test(v) && v.split(':').length > 2) return 'ipv6';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^CVE-\d{4}-\d{4,7}$/i.test(v)) return 'cve';
  if (/^(https?|ftp):\/\/[^\s/$.?#].[^\s]*$/i.test(v)) return 'url';
  if (/^[^@\s]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,63}$/i.test(v)) return 'email';
  if (/^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v)) return 'domain';
  return null;
}

export function copy(text: string) {
  return navigator.clipboard?.writeText(text).catch(() => {});
}
