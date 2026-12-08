import React, { useCallback, useEffect, useState } from "react";
import { api } from "./api.js";
import { useLive } from "./hooks.js";
import { Bars, HBars, Stat, Badge, SEV, n } from "./charts.jsx";
import {
  IconBack,
  IconShield,
  IconShieldCheck,
  IconShieldAlert,
  IconPulse,
  IconFlame,
  IconZap,
  IconTerminal,
  IconServer,
  IconSearch
} from "./icons.jsx";
import { MODE, SYNC, Errors, when, RangeBar } from "./Overview.jsx";
import PolicyTab from "./PolicyTab.jsx";
import { Checks, Alerts } from "./ChecksAlerts.jsx";

function Confirm({ site, onYes, onNo, busy }) {
  return (
    <div className="modal" role="dialog" aria-modal="true">
      <div className="card">
        <h2>Confirm Firewall Bypass for “{site.name}”?</h2>
        <div className="alert bad">
          <b>CRITICAL WARNING:</b> The firewall will stop inspecting and blocking attacks on{" "}
          <b>{site.hostname}</b>. Inbound SQL injection, XSS, and exploit payloads will reach the
          origin application directly!
        </div>
        <p className="small muted">
          Rate limits and security headers remain enforced. Other websites in your cluster are not affected.
        </p>
        <div className="row end" style={{ marginTop: 14 }}>
          <button onClick={onNo}>Cancel & Keep Protected</button>
          <button className="danger" disabled={busy} onClick={onYes}>
            {busy ? "Switching Mode…" : "Yes, Bypass Firewall"}
          </button>
        </div>
      </div>
    </div>
  );
}

function EventModal({ e, siteName, onClose }) {
  const Row = ({ k, v }) => (
    <tr>
      <th style={{ width: 160 }}>{k}</th>
      <td>{v ?? "—"}</td>
    </tr>
  );
  const blocked = e.event_type === "blocked";
  const allowed = e.event_type === "allowed";
  const actionLabel = blocked ? "BLOCKED" : allowed ? "ALLOWED" : "DETECTED";

  return (
    <div className="modal" onClick={onClose}>
      <div className="card wide" onClick={(x) => x.stopPropagation()}>
        <div className="card-header-bar">
          <h2>
            {blocked ? (
              <IconShieldAlert size={20} style={{ color: "var(--bad)" }} />
            ) : (
              <IconFlame size={20} style={{ color: "var(--warn)" }} />
            )}
            Security Incident Investigation
          </h2>
          <button onClick={onClose} className="link">✕</button>
        </div>

        <div className={`alert ${blocked ? "ok" : "warn"}`}>
          <b>{blocked ? "ATTACK MITIGATED & DROPPED" : allowed ? "REQUEST ALLOWED" : "THREAT DETECTED IN MONITORING"}</b>
          <span>
            {blocked
              ? "This request was intercepted by the CyberGuard firewall and terminated with HTTP 403. Origin server was never touched."
              : allowed
              ? "This request passed inspection and was allowed through."
              : `This request matched firewall rules (${e.category || "waf"}) and was ALLOWED through because the site is in “${e.mode || "monitoring"}” mode.`}
          </span>
        </div>

        <div className="scroll">
          <table>
            <tbody>
              <Row k="Timestamp" v={when(e.ts)} />
              <Row k="Website" v={<b>{e.site_name || siteName || e.site_id}</b>} />
              <Row k="Protection Mode" v={<code>{(e.mode || "unknown").toUpperCase()}</code>} />
              <Row k="Action Taken" v={<Badge cls={blocked ? "bad" : allowed ? "ok" : "warn"}>{actionLabel}</Badge>} />
              <Row
                k="Detection Reason"
                v={
                  <>
                    <code>{e.rule_id}</code> — {e.message}
                  </>
                }
              />
              <Row
                k="Severity Level"
                v={<Badge cls={SEV[e.severity]}>{e.severity.toUpperCase()}</Badge>}
              />
              <Row k="Attack Category" v={<b>{e.category}</b>} />
              <Row
                k="Inbound Anomaly Score"
                v={
                  <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: (e.score || 0) >= 5 ? "var(--bad)" : "inherit" }}>
                    {e.score != null ? `${e.score} pts` : "N/A"}
                  </span>
                }
              />
              <Row
                k="Associated Rule IDs"
                v={e.rule_ids.filter((r) => r !== e.rule_id).join(", ") || "None"}
              />
              <Row
                k="Request URI"
                v={
                  <code>
                    {e.method} {e.path}
                    {e.query ? "?" + e.query : ""}
                  </code>
                }
              />
              <Row
                k="Matched Payload String"
                v={
                  e.data ? (
                    <code style={{ background: "rgba(239, 68, 68, 0.15)", borderColor: "var(--bad)", color: "#ff8b8b" }}>
                      {e.data}
                    </code>
                  ) : (
                    "Payload matched regex / pattern"
                  )
                }
              />
              <Row k="HTTP Status Response" v={<code>{e.status}</code>} />
              <Row k="Source Client IP" v={<code>{e.client_ip || "Unknown"}</code>} />
              <Row k="User-Agent" v={<span className="small">{e.user_agent || "None specified"}</span>} />
              <Row k="Enforced Policy" v={e.policy_version ? `Version ${e.policy_version}` : "Unknown"} />
              <Row k="Transaction ID" v={<code className="small">{e.id}</code>} />
            </tbody>
          </table>
        </div>

        <p className="small muted" style={{ marginTop: 12 }}>
          Privacy Safeguard: Sensitive authentication tokens, passwords, and payment card numbers
          are automatically redacted prior to database storage.
        </p>

        <div className="row end" style={{ marginTop: 16 }}>
          <button onClick={onClose} className="primary">Done</button>
        </div>
      </div>
    </div>
  );
}

function Events({ id, siteName }) {
  const [f, setF] = useState({ type: "", severity: "", category: "", rule_id: "", q: "" });
  const [applied, setApplied] = useState(f);
  const [page, setPage] = useState(0);
  const [sel, setSel] = useState(null);

  const qs = () =>
    new URLSearchParams({
      ...Object.fromEntries(Object.entries(applied).filter(([, v]) => v)),
      limit: 15,
      offset: page * 15,
    }).toString();

  const [d, err] = useLive(() => api("GET", `/sites/${id}/events?${qs()}`), [id, applied, page], true);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  return (
    <div className="card">
      <div className="card-header-bar">
        <h2>
          <IconFlame size={18} style={{ color: "var(--accent)" }} />
          Security Incident Log (SIEM Feed)
        </h2>
        <span className="small muted">Real-time ModSecurity & CSRF Audit Ingestion</span>
      </div>

      <div className="filters">
        <select value={f.type} onChange={set("type")}>
          <option value="">All Actions (Blocked & Detected)</option>
          <option value="blocked">Blocked Only (403)</option>
          <option value="detected">Detected Only (Audit)</option>
          <option value="allowed">Allowed</option>
        </select>
        <select value={f.category} onChange={set("category")}>
          <option value="">All Categories</option>
          <option value="csrf">CSRF</option>
          <option value="sqli">SQL Injection</option>
          <option value="xss">XSS</option>
          <option value="lfi">Path Traversal</option>
          <option value="rce">Command Injection</option>
          <option value="protocol">Protocol</option>
        </select>
        <select value={f.severity} onChange={set("severity")}>
          <option value="">All Severities</option>
          {["critical", "high", "medium", "low", "informational"].map((s) => (
            <option key={s} value={s}>
              {s.toUpperCase()}
            </option>
          ))}
        </select>
        <input
          placeholder="Filter by Rule ID (e.g. 942100)"
          value={f.rule_id}
          onChange={set("rule_id")}
        />
        <input
          placeholder="Search URI path or message…"
          value={f.q}
          onChange={set("q")}
        />
        <button
          className="primary"
          onClick={() => {
            setPage(0);
            setApplied(f);
          }}
        >
          <IconSearch size={14} /> Filter
        </button>
      </div>

      <Errors err={err} />

      {!d ? (
        <p className="muted center" style={{ padding: 24 }}>Loading security incidents…</p>
      ) : d.items.length === 0 ? (
        <div className="empty">
          <b>No Incident Events Match Filter</b>
          <p className="muted">Normal legitimate traffic does not generate WAF security events.</p>
        </div>
      ) : (
        <div className="scroll">
          <table className="click">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Action</th>
                <th>Mode</th>
                <th>Severity</th>
                <th>Matched Rule & Reason</th>
                <th>Target Request</th>
                <th>Source IP</th>
              </tr>
            </thead>
            <tbody>
              {d.items.map((e) => (
                <tr key={e.id} onClick={() => setSel(e)}>
                  <td className="small">{when(e.ts)}</td>
                  <td>
                    <Badge cls={e.event_type === "blocked" ? "bad" : e.event_type === "allowed" ? "ok" : "warn"}>
                      {e.event_type.toUpperCase()}
                    </Badge>
                  </td>
                  <td className="small"><code>{(e.mode || "—").toUpperCase()}</code></td>
                  <td>
                    <Badge cls={SEV[e.severity]}>{e.severity.toUpperCase()}</Badge>
                  </td>
                  <td>
                    <code>{e.rule_id}</code>{" "}
                    {e.category && <span className="badge neutral" style={{ marginLeft: 4 }}>{e.category.toUpperCase()}</span>}
                    <div className="small muted">{e.message}</div>
                  </td>
                  <td>
                    <code>
                      {e.method} {e.path}
                    </code>
                  </td>
                  <td>
                    <code className="small">{e.client_ip || "—"}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {d && (
        <div className="row between" style={{ marginTop: 14 }}>
          <span className="small muted">{d.total} total matching events</span>
          <div style={{ display: "flex", gap: 8 }}>
            <button disabled={page === 0} onClick={() => setPage(page - 1)}>
              ← Previous Page
            </button>
            <button disabled={(page + 1) * 15 >= d.total} onClick={() => setPage(page + 1)}>
              Next Page →
            </button>
          </div>
        </div>
      )}

      {sel && <EventModal e={sel} siteName={siteName} onClose={() => setSel(null)} />}
    </div>
  );
}

function Traffic({ id }) {
  const [range, setRange] = useState("1h");
  const [live, setLive] = useState(true);
  const [t] = useLive(() => api("GET", `/sites/${id}/analytics/traffic?range=${range}`), [id, range], live);
  const [s] = useLive(() => api("GET", `/sites/${id}/analytics/security?range=${range}`), [id, range], live);

  if (!t || !s) return <p className="muted center" style={{ padding: 24 }}>Aggregating telemetry data…</p>;

  return (
    <div>
      <div className="row between" style={{ marginBottom: 14 }}>
        <h2 style={{ margin: 0 }}>Traffic & Mitigation Telemetry</h2>
        <RangeBar {...{ range, setRange, live, setLive }} />
      </div>

      <div className="grid6">
        <Stat label="Total Requests" value={n(t.totals.total)} icon={<IconPulse size={16} />} />
        <Stat label="Clean / Allowed" value={n(t.totals.allowed)} tone="green" icon={<IconShieldCheck size={16} />} />
        <Stat label="Threats Dropped" value={n(t.totals.blocked)} tone="red" icon={<IconShieldAlert size={16} />} />
        <Stat label="Rate Limited" value={n(t.totals.rate_limited)} tone="purple" icon={<IconZap size={16} />} />
        <Stat label="Audit Detections" value={n(s.by_type.detected)} tone="amber" icon={<IconFlame size={16} />} />
        <Stat
          label="Proxy Latency"
          value={t.totals.avg_latency_ms == null ? "—" : `${t.totals.avg_latency_ms} ms`}
          sub={t.totals.max_latency_ms != null ? `peak ${t.totals.max_latency_ms} ms` : null}
          icon={<IconTerminal size={16} />}
        />
      </div>

      <div className="card">
        <div className="card-header-bar">
          <h2>Traffic Throughput Over Time</h2>
          <span className="small muted">Window: {range}</span>
        </div>
        <Bars series={t.series} />
      </div>

      <div className="cols">
        <div className="card">
          <div className="card-header-bar">
            <h2>Threat Category Distribution</h2>
            <span className="small muted">CRS Signatures</span>
          </div>
          <HBars items={s.by_category} />
          <p className="small muted" style={{ marginTop: 12 }}>{s.note}</p>
        </div>

        <div className="card">
          <div className="card-header-bar">
            <h2>Top Triggered CRS Rules</h2>
            <span className="small muted">Hit Count</span>
          </div>
          {s.top_rules.length === 0 ? (
            <p className="muted center" style={{ padding: 24 }}>No rules triggered in this period.</p>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Description</th>
                    <th style={{ textAlign: "right" }}>Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {s.top_rules.map((r) => (
                    <tr key={r.rule_id + r.message}>
                      <td><code>{r.rule_id}</code></td>
                      <td className="small">{r.message}</td>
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
      </div>
    </div>
  );
}

export default function SiteDetail({ id, user, back, initialTab = "protection" }) {
  const [tab, setTab] = useState(initialTab);
  const [s, setS] = useState(null);
  const [pol, setPol] = useState(null);
  const [vers, setVers] = useState([]);
  const [audit, setAudit] = useState([]);
  const [health, setHealth] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);

  const canWrite = user.role !== "analyst";

  const load = useCallback(async () => {
    try {
      const [a, b, c, pRec] = await Promise.all([
        api("GET", `/sites/${id}`),
        api("GET", `/sites/${id}/policy/versions`),
        api("GET", `/sites/${id}/audit?limit=25`),
        api("GET", `/sites/${id}/policy`).catch(() => null),
      ]);
      setS(a);
      setVers(b);
      setAudit(c.items);
      if (pRec?.config) setPol(pRec.config);
    } catch (x) {
      setErr(x);
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  const act = async (fn) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
      setConfirm(false);
      load();
    }
  };

  const setMode = (mode) =>
    act(() =>
      api("PUT", `/sites/${id}/protection`, {
        mode,
        expected_version: s.protection.effective_version,
      })
    );

  const setCsrf = (csrf_protection) =>
    act(() =>
      api("PUT", `/sites/${id}/protection`, {
        csrf_protection,
        expected_version: s.protection.effective_version,
      })
    );

  const rollback = (v) =>
    act(() =>
      api("POST", `/sites/${id}/policy/rollback`, {
        to_version: v,
        expected_version: s.protection.effective_version,
      })
    );

  const check = () => {
    setHealth("Probing active proxy & ModSecurity canary…");
    api("GET", `/sites/${id}/health`)
      .then(setHealth)
      .catch((x) => setHealth({ status: "unavailable", detail: x.message }));
  };

  const remove = () =>
    window.confirm(`Permanently remove ${s.name}? Proxy routing is unlinked; historical audit trail is retained.`) &&
    act(async () => {
      await api("DELETE", `/sites/${id}`);
      back();
    });

  if (!s) {
    return (
      <main>
        <button className="link backlink" onClick={back}>
          <IconBack /> Back to Fleet Overview
        </button>
        <Errors err={err} />
        <p className="muted center" style={{ padding: 40 }}>Loading website configuration…</p>
      </main>
    );
  }

  const p = s.protection;
  const cur = MODE[p.effective_mode] || { label: p.effective_mode.toUpperCase(), cls: "bad", help: "" };
  const sy = SYNC[p.sync_state] || [p.sync_state.toUpperCase(), "warn"];

  const card = (mode, title, sub) => (
    <button
      disabled={!canWrite || busy || p.effective_mode === mode}
      data-mode={mode}
      aria-pressed={p.effective_mode === mode}
      className={`modecard ${p.effective_mode === mode ? "on" : ""}`}
      onClick={() => (mode === "disabled" ? setConfirm(true) : setMode(mode))}
    >
      <b>{title}</b>
      <small>{sub}</small>
    </button>
  );

  return (
    <main>
      <button className="link backlink" onClick={back}>
        <IconBack /> Back to Fleet Overview
      </button>

      {/* Endpoint Tactical Header */}
      <div className="sitehead">
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {p.effective_mode === "blocking" ? (
              <IconShieldCheck size={26} style={{ color: "var(--ok)" }} />
            ) : p.effective_mode === "monitoring" ? (
              <IconShield size={26} style={{ color: "var(--warn)" }} />
            ) : (
              <IconShieldAlert size={26} style={{ color: "var(--bad)" }} />
            )}
            <h1>{s.name}</h1>
          </div>
          <div className="muted small" style={{ marginTop: 2 }}>
            Public Route: <code>{s.hostname}</code> · Origin: <code>{s.origin_scheme}://{s.origin_host}:{s.origin_port}</code>
          </div>
        </div>
        <div className="badges">
          <Badge cls={cur.cls}>{cur.label}</Badge>
          <Badge cls={sy[1]}>{sy[0]}</Badge>
        </div>
      </div>

      {/* Subnavigation Tabs */}
      <div className="tabs">
        {[
          ["protection", "Firewall Control"],
          ["policy", "Rules & Policy"],
          ["traffic", "Traffic Telemetry"],
          ["events", "Security Events"],
          ["checks", "Posture Scan"],
          ["alerts", "Alert Rules"],
          ["history", "Version History"],
        ].map(([k, l]) => (
          <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {l}
          </button>
        ))}
      </div>

      <Errors err={err} />
      {s.warnings.map((w, i) => (
        <div
          key={i}
          className={`alert ${
            p.effective_mode === "disabled" ||
            p.sync_state !== "in_sync" ||
            p.requested_status === "failed"
              ? "bad"
              : "warn"
          }`}
        >
          <b>⚠ Operational Warning:</b> {w}
        </div>
      ))}

      {tab === "protection" && (
        <>
          <div className="card highlight">
            <div className="card-header-bar">
              <h2>
                <IconShield size={18} style={{ color: "var(--accent)" }} />
                WAF Defense State (Policy v{p.effective_version})
              </h2>
              {p.requested_version !== p.effective_version && (
                <span className="small muted">
                  Requested v{p.requested_version}: {p.requested_status}
                </span>
              )}
            </div>
            <p className="muted small" style={{ marginBottom: 16 }}>
              {cur.help}
            </p>

            <div className="modes">
              {card("blocking", "Active Blocking (Enforcing)", "Inspect inbound requests; drop attacks with HTTP 403")}
              {card("monitoring", "Detection Only (Audit)", "Log all attack matches into SIEM feed; do not block")}
              {card("disabled", "Firewall Bypass (Disabled)", "Deactivate WAF inspection entirely; forward traffic directly")}
            </div>

            {!canWrite && (
              <p className="small muted" style={{ marginTop: 12 }}>
                Read-only role: Operator account does not have write authorization to modify policy state.
              </p>
            )}

            <div style={{ marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--line)" }} className="small muted">
              <b>Verification Guarantee:</b> When you change mode, CyberGuard builds a deterministic
              NGINX release directory, runs <code>nginx -t</code>, gracefully reloads workers, and verifies
              the live canary probe. If any step fails, the previous release is automatically restored with zero downtime.
            </div>
          </div>

          <div className="card">
            <div className="card-header-bar">
              <h2>
                <IconShieldCheck size={18} style={{ color: "var(--accent)" }} />
                Per-Website Protection Controls
              </h2>
              <span className="small muted">Independent Protection Modules</span>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Protection Module</th>
                    <th>Scope</th>
                    <th>Status</th>
                    <th style={{ textAlign: "right" }}>Control</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    ["SQL Injection", "OWASP CRS 942xxx", p.effective_mode !== "disabled"],
                    ["XSS (Cross-Site Scripting)", "OWASP CRS 941xxx", p.effective_mode !== "disabled"],
                    ["Path Traversal", "OWASP CRS 930xxx", p.effective_mode !== "disabled"],
                    ["Rate Limiting", `${pol?.rate_limits?.length || 0} rule(s)`, (pol?.rate_limits?.length || 0) > 0],
                  ].map(([name, scope, on]) => (
                    <tr key={name}>
                      <td><b>{name}</b></td>
                      <td className="small muted">{scope}</td>
                      <td>
                        <Badge cls={on ? (p.effective_mode === "monitoring" ? "warn" : "ok") : "neutral"}>
                          {on ? (p.effective_mode === "monitoring" ? "ON (MONITORING)" : "ON") : "OFF"}
                        </Badge>
                      </td>
                      <td style={{ textAlign: "right" }} className="small muted">
                        {name === "Rate Limiting" ? "Managed in Rules & Policy" : "Controlled by WAF Mode"}
                      </td>
                    </tr>
                  ))}
                  <tr>
                    <td>
                      <b>CSRF Protection</b>
                      <div className="small muted">Origin / Referer / Sec-Fetch-Site / Token / SameSite</div>
                    </td>
                    <td className="small muted">POST, PUT, PATCH, DELETE</td>
                    <td>
                      <Badge cls={p.effective_mode === "disabled" || p.csrf_protection === false ? "bad" : p.effective_mode === "monitoring" ? "warn" : "ok"}>
                        {p.effective_mode === "disabled"
                          ? "BYPASSED (WAF DISABLED)"
                          : p.csrf_protection === false
                          ? "OFF"
                          : p.effective_mode === "monitoring"
                          ? "ON (MONITORING)"
                          : "ON (BLOCKING)"}
                      </Badge>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canWrite ? (
                        <button
                          className={p.csrf_protection === false ? "primary" : "danger"}
                          style={{ padding: "5px 12px", fontSize: 12 }}
                          disabled={busy}
                          onClick={() => setCsrf(p.csrf_protection === false)}
                        >
                          {p.csrf_protection === false ? "Turn CSRF ON" : "Turn CSRF OFF"}
                        </button>
                      ) : (
                        <span className="small muted">Read-only</span>
                      )}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="cols">
            <div className="card">
              <div className="card-header-bar">
                <h2>Live Proxy Diagnostic Probe</h2>
                <button onClick={check} className="primary" style={{ padding: "5px 12px", fontSize: 12 }}>
                  Run Probe
                </button>
              </div>
              <p className="small muted">
                Validates the local NGINX state listener and fires a benign canary payload (<code>/__cg_canary</code>)
                to confirm that active rule enforcement matches the database state.
              </p>
              {health && (
                <div style={{ marginTop: 12, padding: 12, background: "var(--raised)", borderRadius: "var(--radius)" }}>
                  {typeof health === "string" ? (
                    <span className="small">{health}</span>
                  ) : (
                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <Badge cls={health.status === "healthy" ? "ok" : "bad"}>
                        {health.status.toUpperCase()}
                      </Badge>
                      <span className="small">{health.detail}</span>
                    </div>
                  )}
                </div>
              )}
            </div>

            {s.origin_host && (
              <div className="card">
                <div className="card-header-bar">
                  <h2>Routing & Network Spec</h2>
                  <span className="small muted">Reverse Proxy Target</span>
                </div>
                <div className="scroll">
                  <table>
                    <tbody>
                      <tr>
                        <th style={{ width: 120 }}>Origin Server</th>
                        <td><code>{s.origin_scheme}://{s.origin_host}:{s.origin_port}</code></td>
                      </tr>
                      <tr>
                        <th>Hostnames</th>
                        <td>{s.allowed_hostnames.join(", ")}</td>
                      </tr>
                      <tr>
                        <th>Environment</th>
                        <td><span className="badge neutral">{s.environment || "Production"}</span></td>
                      </tr>
                      <tr>
                        <th>SSL Verification</th>
                        <td>{s.tls_verify ? "Enforced (CA Bundle)" : "Disabled for local origin"}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {user.role === "admin" && (
            <div style={{ marginTop: 16 }}>
              <button className="danger" onClick={remove} disabled={busy}>
                Decommission Website Endpoint
              </button>
            </div>
          )}
        </>
      )}

      {tab === "policy" && <PolicyTab id={id} user={user} onSaved={load} />}
      {tab === "checks" && <Checks id={id} user={user} />}
      {tab === "alerts" && <Alerts id={id} user={user} />}
      {tab === "traffic" && <Traffic id={id} />}
      {tab === "events" && <Events id={id} siteName={s.name} />}

      {tab === "history" && (
        <>
          <div className="card">
            <div className="card-header-bar">
              <h2>Immutable Policy Release Versions</h2>
              <span className="small muted">Rollback Engine</span>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>Defense Mode</th>
                    <th>Deployment Status</th>
                    <th>Author</th>
                    <th>Created At</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {vers.map((v) => (
                    <tr key={v.version}>
                      <td><b>v{v.version}</b></td>
                      <td>
                        <Badge cls={MODE[v.config.mode]?.cls || "neutral"}>
                          {v.config.mode.toUpperCase()}
                        </Badge>
                      </td>
                      <td>
                        <Badge cls={v.status === "applied" ? "ok" : "bad"}>
                          {v.status.toUpperCase()}
                        </Badge>
                        {v.rollback_of && <span className="small muted"> (Rollback of v{v.rollback_of})</span>}
                        {v.error && <div className="small" style={{ color: "var(--bad)" }}>{v.error}</div>}
                      </td>
                      <td>{v.created_by}</td>
                      <td className="small">{when(v.created_at)}</td>
                      <td style={{ textAlign: "right" }}>
                        {canWrite && v.status === "applied" && v.version !== p.effective_version && (
                          <button
                            disabled={busy}
                            onClick={() => rollback(v.version)}
                            style={{ padding: "4px 10px", fontSize: 12 }}
                          >
                            Restore Version
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <div className="card-header-bar">
              <h2>Administrative Audit Trail</h2>
              <span className="small muted">Tamper-Evident History</span>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Operator</th>
                    <th>Action</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td className="small">{when(a.ts)}</td>
                      <td><b>{a.actor}</b></td>
                      <td><code>{a.action}</code></td>
                      <td>
                        <Badge cls={a.result === "success" ? "ok" : "bad"}>
                          {a.result.toUpperCase()}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {confirm && (
        <Confirm site={s} busy={busy} onNo={() => setConfirm(false)} onYes={() => setMode("disabled")} />
      )}
    </main>
  );
}
