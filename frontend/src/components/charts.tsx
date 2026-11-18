import { useState } from 'react';
import { fmt } from '../lib';

// Horizontal bar list: label + value always visible as text, so colour
// never carries meaning alone.
export function BarList({
  items,
  color = 'var(--series-1)',
  colorFor,
  labelFor = (k) => k,
  onSelect,
}: {
  items: { key: string; count: number }[];
  color?: string;
  colorFor?: (key: string) => string;
  labelFor?: (key: string) => string;
  onSelect?: (key: string) => void;
}) {
  const max = Math.max(1, ...items.map((i) => i.count));
  const total = items.reduce((s, i) => s + i.count, 0);
  if (!items.length) return <p className="muted small">No data yet.</p>;
  return (
    <ul className="barlist">
      {items.map((i) => {
        const pct = total ? Math.round((i.count / total) * 100) : 0;
        const content = (
          <>
            <span className="barlist-label">{labelFor(i.key)}</span>
            <span className="barlist-track">
              <span className="barlist-fill" style={{ width: `${(i.count / max) * 100}%`, background: colorFor ? colorFor(i.key) : color }} />
            </span>
            <span className="barlist-value">
              {fmt(i.count)} <span className="muted">· {pct}%</span>
            </span>
          </>
        );
        return (
          <li key={i.key}>
            {onSelect ? (
              <button type="button" className="barlist-row" onClick={() => onSelect(i.key)} title={`${labelFor(i.key)}: ${i.count}`}>
                {content}
              </button>
            ) : (
              <div className="barlist-row" title={`${labelFor(i.key)}: ${i.count}`}>
                {content}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

// 14-day stacked column chart of ledger activity with per-day hover tooltip.
export function ActivityChart({ data }: { data: { day: string; submissions: number; votes: number }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640;
  const H = 200;
  const pad = { top: 12, right: 8, bottom: 26, left: 32 };
  const innerW = W - pad.left - pad.right;
  const innerH = H - pad.top - pad.bottom;
  const rawMax = Math.max(1, ...data.map((d) => d.submissions + d.votes));
  const step = rawMax <= 5 ? 1 : rawMax <= 20 ? 5 : rawMax <= 50 ? 10 : Math.ceil(rawMax / 50) * 10;
  const max = Math.ceil(rawMax / step) * step;
  const ticks = Array.from({ length: max / step + 1 }, (_, i) => i * step).filter((_, i, a) => a.length <= 6 || i % 2 === 0);
  const slot = innerW / data.length;
  const barW = Math.min(28, slot * 0.62);
  const y = (v: number) => pad.top + innerH - (v / max) * innerH;
  const label = (day: string) => new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
  const h = hover !== null ? data[hover] : null;

  return (
    <div className="chart">
      <div className="legend" aria-hidden="true">
        <span>
          <i style={{ background: 'var(--series-1)' }} /> Indicator submissions
        </span>
        <span>
          <i style={{ background: 'var(--series-2)' }} /> Votes &amp; revocations
        </span>
      </div>
      <div className="chart-box">
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Ledger transactions per day over the last 14 days" onMouseLeave={() => setHover(null)}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.left} x2={W - pad.right} y1={y(t)} y2={y(t)} className="grid" />
              <text x={pad.left - 8} y={y(t)} className="axis" textAnchor="end" dominantBaseline="middle">
                {t}
              </text>
            </g>
          ))}
          {data.map((d, i) => {
            const cx = pad.left + slot * i + slot / 2;
            const x = cx - barW / 2;
            const subH = (d.submissions / max) * innerH;
            const voteH = (d.votes / max) * innerH;
            const base = pad.top + innerH;
            return (
              <g key={d.day}>
                {hover === i && <rect x={pad.left + slot * i} y={pad.top} width={slot} height={innerH} className="hover-band" />}
                {d.submissions > 0 && <rect x={x} y={base - subH} width={barW} height={subH} rx={2} fill="var(--series-1)" />}
                {d.votes > 0 && (
                  <rect x={x} y={base - subH - voteH} width={barW} height={Math.max(voteH - 2, 1)} rx={2} fill="var(--series-2)" />
                )}
                {(i % 2 === data.length % 2 || data.length <= 7) && (
                  <text x={cx} y={H - 8} className="axis" textAnchor="middle">
                    {label(d.day)}
                  </text>
                )}
                <rect
                  x={pad.left + slot * i}
                  y={pad.top}
                  width={slot}
                  height={innerH}
                  fill="transparent"
                  onMouseEnter={() => setHover(i)}
                  onFocus={() => setHover(i)}
                  tabIndex={0}
                  aria-label={`${label(d.day)}: ${d.submissions} submissions, ${d.votes} votes`}
                />
              </g>
            );
          })}
          <line x1={pad.left} x2={W - pad.right} y1={pad.top + innerH} y2={pad.top + innerH} className="baseline" />
        </svg>
        {h && hover !== null && (
          <div className="tooltip" style={{ left: `${((pad.left + slot * hover + slot / 2) / W) * 100}%` }}>
            <strong>{label(h.day)}</strong>
            <div>
              <i style={{ background: 'var(--series-1)' }} /> Submissions <b>{h.submissions}</b>
            </div>
            <div>
              <i style={{ background: 'var(--series-2)' }} /> Votes <b>{h.votes}</b>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
