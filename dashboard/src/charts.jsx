import React from "react";

export const n = (x) => (x == null ? "—" : x >= 1000000 ? (x / 1000000).toFixed(2) + "M" : x >= 10000 ? (x / 1000).toFixed(1) + "k" : String(x));

export const Badge = ({ cls = "neutral", children, dot = true, icon = null }) => (
  <span className={`badge ${cls}`}>
    {icon}
    {dot && !icon && <span className="badge-dot" />}
    <span>{children}</span>
  </span>
);

export const SEV = {
  critical: "bad",
  high: "bad",
  medium: "warn",
  low: "ok",
  informational: "neutral",
};

export function Stat({ label, value, tone, sub, icon = null, trend = null, badge = null }) {
  return (
    <div className={`metric ${tone || ""}`}>
      <div className="metric-header">
        <span className="metric-label">{label}</span>
        {icon && <span className="metric-icon">{icon}</span>}
      </div>
      <div className="metric-value-row">
        <b>{value}</b>
        {badge && <span className="metric-badge">{badge}</span>}
      </div>
      {(sub || trend) && (
        <div className="metric-footer">
          {trend && <span className={`metric-trend ${trend.type || "up"}`}>{trend.text}</span>}
          {sub && <small>{sub}</small>}
        </div>
      )}
    </div>
  );
}

// Stacked bars: allowed / rejected / limited / blocked per time bucket.
export function Bars({ series = [], height = 160 }) {
  const W = 640, pad = 24, bw = W / Math.max(series.length, 1);
  const tot = (s) => (s.allowed || 0) + (s.rejected || 0) + (s.limited || 0) + (s.blocked || 0);
  const max = Math.max(1, ...series.map(tot));
  const h = (v) => (v / max) * (height - pad - 12);
  const label = (t) => (t ? t.slice(5, 16).replace("T", " ") : "");
  const empty = series.length === 0 || series.every((s) => tot(s) === 0);

  return (
    <div className="chart-wrapper">
      <svg viewBox={`0 0 ${W} ${height}`} width="100%" role="img" aria-label="Live Traffic Telemetry">
        <defs>
          <linearGradient id="flowGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#38bdf8" />
            <stop offset="100%" stopColor="#0284c7" />
          </linearGradient>
          <linearGradient id="badGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#f87171" />
            <stop offset="100%" stopColor="#dc2626" />
          </linearGradient>
          <linearGradient id="warnGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#fbbf24" />
            <stop offset="100%" stopColor="#d97706" />
          </linearGradient>
          <linearGradient id="purGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#c084fc" />
            <stop offset="100%" stopColor="#9333ea" />
          </linearGradient>
          <filter id="glowDrop" x="-20%" y="-20%" width="140%" height="140%">
            <feDropShadow dx="0" dy="2" stdDeviation="2" floodColor="#f87171" floodOpacity="0.4" />
          </filter>
        </defs>

        {/* Grid lines */}
        <line x1="0" x2={W} y1={height - pad} y2={height - pad} className="axis-line" />
        <line x1="0" x2={W} y1={(height - pad) / 2} y2={(height - pad) / 2} className="grid-line" strokeDasharray="3 3" />

        {series.map((s, i) => {
          let y = height - pad;
          const seg = (v, fill, hasFilter = false) => {
            const hh = h(v);
            y -= hh;
            return hh > 0 ? (
              <rect
                key={fill + y}
                x={i * bw + 1.5}
                y={y}
                width={Math.max(bw - 3, 2)}
                height={hh}
                rx="2"
                fill={fill}
                filter={hasFilter ? "url(#glowDrop)" : undefined}
                className="bar-segment"
              />
            ) : null;
          };
          return (
            <g key={s.t || i} className="bar-group">
              <title>{`${label(s.t)}: ${s.allowed} allowed, ${s.blocked} blocked, ${s.limited || 0} rate-limited, ${s.rejected} rejected`}</title>
              {seg(s.allowed || 0, "url(#flowGrad)")}
              {seg(s.rejected || 0, "url(#warnGrad)")}
              {seg(s.limited || 0, "url(#purGrad)")}
              {seg(s.blocked || 0, "url(#badGrad)", true)}
            </g>
          );
        })}

        <text x="4" y={height - 6} className="axis-label">{label(series[0]?.t)}</text>
        <text x={W - 4} y={height - 6} textAnchor="end" className="axis-label">{label(series[series.length - 1]?.t)}</text>
        <text x={W - 4} y="14" textAnchor="end" className="axis-label peak-tag">PEAK {n(max)} REQ</text>
      </svg>
      {empty && <div className="chart-empty">No request traffic recorded in this timeframe.</div>}
      <div className="chart-legend">
        <span><i className="legend-dot dot-flow" /> Clean / Allowed</span>
        <span><i className="legend-dot dot-bad" /> Dropped / Blocked (403)</span>
        <span><i className="legend-dot dot-pur" /> Throttled / 429</span>
        <span><i className="legend-dot dot-warn" /> Rejected Protocol (4xx)</span>
      </div>
    </div>
  );
}

export function HBars({ items = [], colorFor, empty = "No threats detected in this timeframe." }) {
  if (!items.length || items.every((i) => !i.value)) {
    return <div className="chart-empty">{empty}</div>;
  }
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="hbars-list">
      {items.map((i) => {
        const pct = Math.round((i.value / max) * 100);
        const barClass = colorFor ? colorFor(i.label) : "b-acc";
        return (
          <div className="hbar-row" key={i.label}>
            <div className="hbar-meta">
              <span className="hbar-label">{i.label}</span>
              <span className="hbar-count"><b>{n(i.value)}</b> hits</span>
            </div>
            <div className="hbar-track">
              <div
                className={`hbar-fill ${barClass}`}
                style={{ width: `${Math.max(pct, 3)}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

// Circular gauge for visual defense metrics
export function DefenseGauge({ score = 100, label = "Threat Block Ratio", status = "ENFORCING" }) {
  const r = 44, stroke = 8, c = 2 * Math.PI * r;
  const offset = c - (score / 100) * c;
  const isHealthy = score >= 90;
  return (
    <div className="defense-gauge">
      <div className="gauge-svg-wrap">
        <svg width="110" height="110" viewBox="0 0 110 110">
          <circle cx="55" cy="55" r={r} stroke="var(--line-2)" strokeWidth={stroke} fill="none" />
          <circle
            cx="55"
            cy="55"
            r={r}
            stroke={isHealthy ? "var(--ok)" : "var(--warn)"}
            strokeWidth={stroke}
            fill="none"
            strokeDasharray={c}
            strokeDashoffset={offset}
            strokeLinecap="round"
            transform="rotate(-90 55 55)"
            style={{ transition: "stroke-dashoffset 0.8s ease" }}
          />
        </svg>
        <div className="gauge-center">
          <span className="gauge-num">{score}%</span>
          <span className="gauge-tag">{status}</span>
        </div>
      </div>
      <div className="gauge-info">
        <b>{label}</b>
        <small className="muted">WAF Inspection Active</small>
      </div>
    </div>
  );
}
