import React, { useState } from "react";
import { api } from "./api.js";
import { useLive } from "./hooks.js";
import { Bars, HBars, Stat, Badge, SEV, n } from "./charts.jsx";
import {
  IconShield,
  IconShieldAlert,
  IconShieldCheck,
  IconFlame,
  IconRadar,
  IconPulse,
  IconZap,
  IconTerminal,
  IconServer
} from "./icons.jsx";

export const MODE = {
  blocking: {
    label: "ENFORCING",
    cls: "ok",
    sub: "Dropping malicious traffic (403)",
    help: "Active Enforcement: Inbound payloads matching CRS rules are neutralized with HTTP 403 before reaching origin.",
  },
  monitoring: {
    label: "DETECTION ONLY",
    cls: "warn",
    sub: "Inspecting without blocking",
    help: "Monitoring: Attacks are evaluated and written to the ModSecurity audit log, but requests pass through.",
  },
  disabled: {
    label: "BYPASS (DISABLED)",
    cls: "bad",
    sub: "Firewall protection inactive",
    help: "Firewall Bypass: Traffic flows directly to origin without inspection. Limits and hardening remain active.",
  },
};

export const SYNC = {
  in_sync: ["CONFIG VERIFIED", "ok"],
  out_of_sync: ["OUT OF SYNC", "bad"],
  unverified: ["UNVERIFIED", "warn"],
  unknown: ["UNKNOWN", "bad"],
  pending: ["PENDING DEPLOY", "warn"],
};

export const RANGES = ["15m", "1h", "24h", "7d"];

export const Errors = ({ err }) =>
  !err ? null : (
    <div className="alert bad" role="alert">
      <b>{err.message}</b>
      {err.data?.details && (
        <ul>
          {err.data.details.map((d, i) => (
            <li key={i}>{d}</li>
          ))}
        </ul>
      )}
      {err.data?.detail && (
        <div className="small">
          {err.data.stage}: {err.data.detail}
        </div>
      )}
    </div>
  );

export const when = (t) => (t ? new Date(t).toLocaleString() : "—");

export function RangeBar({ range, setRange, live, setLive }) {
  return (
    <div className="row end" style={{ margin: 0 }}>
      <div className="seg">
        {RANGES.map((r) => (
          <button key={r} className={r === range ? "on" : ""} onClick={() => setRange(r)}>
            {r}
          </button>
        ))}
      </div>
      <label className="live">
        <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
        <span className="pulse-dot" style={{ display: live ? "inline-block" : "none" }} />
        Live (5s)
      </label>
    </div>
  );
}

export default function Overview({ user, open, addSite }) {
  const [range, setRange] = useState("1h");
  const [live, setLive] = useState(true);
  const [data, err] = useLive(() => api("GET", `/analytics/overview?range=${range}`), [range], live);
  const [sites] = useLive(() => api("GET", "/sites"), [], live);

  if (!data || !sites) {
    return (
      <main>
        <Errors err={err} />
        <div className="card" style={{ padding: 40, textAlign: "center" }}>
          <IconRadar size={32} className="muted" />
          <p style={{ marginTop: 12 }}>Connecting to CyberGuard Threat Telemetry Stream…</p>
        </div>
      </main>
    );
  }

  const { traffic: tr, security: sec, per_site: ps, pipeline: pl } = data;
  const t = tr.totals;
  const by = Object.fromEntries(ps.map((p) => [p.site_id, p]));
  const attention = sites.filter((s) => s.protection.sync_state !== "in_sync").length;

  // Compute threat level based on blocked/detected attacks
  const totalAttacks = (t.blocked || 0) + (sec.by_type?.detected || 0);
  const defcon =
    totalAttacks > 50 ? { level: "DEFCON 2 - HIGH ALERT", cls: "high" } :
    totalAttacks > 5  ? { level: "DEFCON 3 - ELEVATED", cls: "elevated" } :
    { level: "DEFCON 4 - NORMAL DEFENSE", cls: "normal" };

  return (
    <main>
      {/* High-Tech Command Center HUD */}
      <div className="hud-bar">
        <div className="hud-left">
          <div className="hud-title-wrap">
            <IconShield size={24} style={{ color: "var(--accent)" }} />
            <h1>Firewall Command Center</h1>
          </div>
          <span className={`threat-defcon ${defcon.cls}`}>
            <IconFlame size={13} />
            {defcon.level}
          </span>
          <span className="live-pulse">
            <span className="pulse-dot" />
            Active Mitigation Engine
          </span>
        </div>
        <RangeBar {...{ range, setRange, live, setLive }} />
      </div>

      {pl.status !== "ok" && (
        <div className={`alert ${pl.status === "waiting" ? "warn" : "bad"}`}>
          <b>Event Ingestion Pipeline: {pl.status.toUpperCase()}</b>
          <span>{pl.detail} Live telemetry charts will update as NGINX and ModSecurity logs sync.</span>
        </div>
      )}

      {/* Primary Telemetry Grid */}
      <div className="grid6">
        <Stat
          label="Inbound Requests"
          value={n(t.total)}
          icon={<IconPulse size={16} />}
          sub={t.avg_latency_ms != null ? `avg latency ${t.avg_latency_ms} ms` : "zero-latency proxy"}
        />
        <Stat
          label="Clean / Allowed"
          value={n(t.allowed)}
          tone="green"
          icon={<IconShieldCheck size={16} />}
          sub="verified non-malicious"
        />
        <Stat
          label="Dropped Threats"
          value={n(t.blocked)}
          tone="red"
          icon={<IconShieldAlert size={16} />}
          sub="neutralized with 403"
        />
        <Stat
          label="Detected (Audit Only)"
          value={n(sec.by_type.detected)}
          tone="amber"
          icon={<IconFlame size={16} />}
          sub="monitoring / bypass"
        />
        <Stat
          label="Rate Limited"
          value={n(t.rate_limited)}
          tone="purple"
          icon={<IconZap size={16} />}
          sub="HTTP 429 throttled"
        />
        <Stat
          label="Rejected Protocol"
          value={n(t.rejected)}
          icon={<IconTerminal size={16} />}
          sub="method / size / RFC violation"
        />
        <Stat
          label="Policy Attention"
          value={attention}
          tone={attention ? "red" : "green"}
          icon={<IconServer size={16} />}
          sub={attention ? "desynchronized state" : "all policies verified"}
        />
      </div>

      {/* Traffic Distribution Over Time */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconPulse size={18} style={{ color: "var(--accent)" }} />
            Inbound Traffic & Mitigation Telemetry
          </h2>
          <span className="small muted">Granular window: {range}</span>
        </div>
        <Bars series={tr.series} />
      </div>

      {/* Threat Intelligence Breakdown */}
      <div className="cols">
        <div className="card">
          <div className="card-header-bar">
            <h2>
              <IconFlame size={18} style={{ color: "var(--warn)" }} />
              Detections by Attack Vector
            </h2>
            <span className="small muted">CRS Category Mapping</span>
          </div>
          <HBars items={sec.by_category} />
          <p className="small muted" style={{ marginTop: 12 }}>
            Categorized via OWASP Core Rule Set tags (SQLi, XSS, Path Traversal, Command Injection, Scanner Probe).
          </p>
        </div>

        <div className="card">
          <div className="card-header-bar">
            <h2>
              <IconShieldAlert size={18} style={{ color: "var(--bad)" }} />
              Threat Severity Matrix
            </h2>
            <span className="small muted">ModSecurity Anomaly Rating</span>
          </div>
          <HBars
            items={Object.entries(sec.by_severity).map(([label, value]) => ({ label, value }))}
            colorFor={(l) =>
              ({
                critical: "b-bad",
                high: "b-bad",
                medium: "b-warn",
                low: "b-ok",
              }[l] || "b-mute")
            }
          />
        </div>
      </div>

      {/* Live Rules Fired & Attack Incident Stream */}
      <div className="cols">
        <div className="card">
          <div className="card-header-bar">
            <h2>
              <IconTerminal size={18} style={{ color: "var(--accent)" }} />
              Top Triggered WAF Rules
            </h2>
            <span className="small muted">Active Signatures</span>
          </div>
          {sec.top_rules.length === 0 ? (
            <p className="muted center" style={{ padding: "24px 0" }}>
              No rule signatures matched in this timeframe.
            </p>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Rule ID</th>
                    <th>Signature Description</th>
                    <th style={{ textAlign: "right" }}>Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {sec.top_rules.map((r) => (
                    <tr key={r.rule_id + r.message}>
                      <td>
                        <code>{r.rule_id}</code>
                      </td>
                      <td>{r.message}</td>
                      <td style={{ textAlign: "right", fontFamily: "var(--mono)", fontWeight: 700 }}>
                        {r.count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header-bar">
            <h2>
              <IconFlame size={18} style={{ color: "var(--bad)" }} />
              Recent High / Critical Incidents
            </h2>
            <span className="small muted">Click to inspect payload</span>
          </div>
          {sec.recent.length === 0 ? (
            <p className="muted center" style={{ padding: "24px 0" }}>
              No high-severity attack incidents in this timeframe.
            </p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {sec.recent.map((e) => (
                <div
                  key={e.id}
                  className="ev"
                  onClick={() => open(e.site_id, "events")}
                  title="Click to view SIEM event details"
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Badge cls={e.event_type === "blocked" ? "bad" : "warn"}>
                        {e.event_type.toUpperCase()}
                      </Badge>
                      <b>{e.site_id}</b>
                    </div>
                    <span className="small muted">{when(e.ts)}</span>
                  </div>
                  <div>
                    <code>{e.path}</code>
                  </div>
                  <div className="small muted" style={{ marginTop: 4 }}>
                    {e.message}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Protected Websites Fleet Matrix */}
      <div className="row between" style={{ marginBottom: 12, marginTop: 8 }}>
        <h2 style={{ margin: 0 }}>
          <IconServer size={18} style={{ color: "var(--accent)" }} />
          Protected Web Applications & Hostnames
        </h2>
        {user.role === "admin" && sites.length > 0 && (
          <button className="primary" onClick={addSite}>
            + Add Website Endpoint
          </button>
        )}
      </div>

      {sites.length === 0 ? (
        <div className="card empty">
          <b>No Protected Web Endpoints Registered</b>
          <p className="muted">
            Add a website or reverse proxy endpoint to route and filter traffic through CyberGuard.
          </p>
          {user.role === "admin" ? (
            <button className="primary" onClick={addSite} style={{ marginTop: 12 }}>
              Add First Website
            </button>
          ) : (
            <p className="small">Contact a Platform Administrator to grant you tenant access.</p>
          )}
        </div>
      ) : (
        <div className="sites">
          <div className="sites-head">
            <span>Target Endpoint</span>
            <span>Defense Mode & State</span>
            <span className="num">Requests</span>
            <span className="num">Threats Dropped</span>
            <span className="num">Detections</span>
            <span />
          </div>
          {sites.map((s) => {
            const p = s.protection;
            const md = MODE[p.effective_mode] || { label: p.effective_mode.toUpperCase(), cls: "bad" };
            const sy = SYNC[p.sync_state] || [p.sync_state.toUpperCase(), "warn"];
            const m = by[s.site_id] || {};
            return (
              <div
                key={s.site_id}
                className="siterow"
                data-mode={p.effective_mode}
                role="button"
                tabIndex={0}
                onClick={() => open(s.site_id)}
                onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && open(s.site_id)}
              >
                <div className="sname">
                  <b>{s.name}</b>
                  <div className="muted small">{s.hostname}</div>
                  {s.warnings[0] && <div className="rowwarn">⚠ {s.warnings[0]}</div>}
                </div>
                <div className="badges">
                  <Badge cls={md.cls}>{md.label}</Badge>
                  <Badge cls={p.effective_mode === "disabled" || p.csrf_protection === false ? "warn" : "ok"}>
                    CSRF {p.effective_mode === "disabled" || p.csrf_protection === false ? "OFF" : "ON"}
                  </Badge>
                  <Badge cls={sy[1]}>{sy[0]}</Badge>
                </div>
                <span className="num">{n(m.total)}</span>
                <span className="num" style={{ color: m.blocked ? "var(--bad)" : "inherit" }}>
                  {n(m.blocked)}
                </span>
                <span className="num" style={{ color: m.detected ? "var(--warn)" : "inherit" }}>
                  {n(m.detected)}
                </span>
                <div className="siterow-action">➔</div>
              </div>
            );
          })}
        </div>
      )}

      {/* Interactive Attack Simulation Lab Banner */}
      <div className="attack-lab-banner">
        <div className="attack-lab-content">
          <b>Interactive Attack Simulation & Verification Lab</b>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            CyberGuard includes realistic vulnerable training targets (SQLi, Reflected & Stored XSS,
            Path Traversal, IDOR, Price Tampering). Test blocking vs bypass directly in your browser:
          </p>
        </div>
        <div className="attack-lab-links">
          <a
            href="http://bank.localhost:8000"
            target="_blank"
            rel="noreferrer"
            className="attack-lab-btn"
          >
            Launch ZenithBank Demo (bank.localhost:8000) ↗
          </a>
          <a
            href="http://shop.localhost:8000"
            target="_blank"
            rel="noreferrer"
            className="attack-lab-btn"
          >
            Launch ShopEasy Demo (shop.localhost:8000) ↗
          </a>
          <a
            href="http://evil.localhost:8000"
            target="_blank"
            rel="noreferrer"
            className="attack-lab-btn"
          >
            Launch EvilSite CSRF Demo (evil.localhost:8000) ↗
          </a>
        </div>
      </div>
    </main>
  );
}
