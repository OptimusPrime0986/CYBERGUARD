import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import { Badge } from "./charts.jsx";
import { Errors, when } from "./Overview.jsx";
import {
  IconChecks,
  IconShieldAlert,
  IconBell,
  IconPulse,
  IconTerminal
} from "./icons.jsx";

const ST = {
  pass: ["ok", "PASSED"],
  fail: ["bad", "FAILED"],
  warn: ["warn", "WARNING"],
  info: ["neutral", "INFO"],
};

export function Checks({ id, user }) {
  const [r, setR] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("GET", `/sites/${id}/scan`).then(setR).catch(setErr);
  }, [id]);

  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      setR(await api("POST", `/sites/${id}/scan`));
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  const order = ["fail", "warn", "pass", "info"];
  const summary = r?.summary || { pass: 0, fail: 0, warn: 0, info: 0 };
  const totalFindings = summary.pass + summary.fail + summary.warn;
  const postureScore =
    totalFindings > 0 ? Math.round((summary.pass / totalFindings) * 100) : 100;
  const grade =
    postureScore >= 90 ? "A+" :
    postureScore >= 80 ? "A" :
    postureScore >= 70 ? "B" :
    postureScore >= 50 ? "C" : "F";

  return (
    <div className="card">
      <div className="card-header-bar">
        <h2>
          <IconChecks size={18} style={{ color: "var(--ok)" }} />
          Automated Security Posture & Vulnerability Scanner
        </h2>
        {user.role !== "analyst" && (
          <button className="primary" disabled={busy} onClick={run}>
            {busy ? "Executing Probe Scan…" : "Run Security Scan Now"}
          </button>
        )}
      </div>

      <p className="small muted">
        Audits how this endpoint is <b>configured</b> in production (HTTP headers, sensitive file exposure,
        TLS termination, HSTS, generic error masking, and rate limits). Probes are executed live through the proxy.
      </p>

      <Errors err={err} />
      {r?.error && <div className="alert warn">{r.error}</div>}

      {!r?.findings ? (
        <p className="muted center" style={{ padding: 24 }}>No scan executed for this endpoint yet.</p>
      ) : (
        <>
          {/* Posture Score HUD */}
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              background: "var(--raised)",
              padding: "16px 20px",
              borderRadius: "var(--radius)",
              marginBottom: 16,
              border: "1px solid var(--line)",
              flexWrap: "wrap",
              gap: 14,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
              <div
                style={{
                  fontSize: 28,
                  fontWeight: 800,
                  fontFamily: "var(--mono)",
                  color: postureScore >= 80 ? "var(--ok)" : postureScore >= 60 ? "var(--warn)" : "var(--bad)",
                }}
              >
                GRADE {grade}
              </div>
              <div>
                <b>Security Hardening Score: {postureScore}%</b>
                <div className="small muted">Last audited: {when(r.ts)}</div>
              </div>
            </div>

            <div className="badges">
              <Badge cls="bad">{summary.fail || 0} Critical Gaps</Badge>
              <Badge cls="warn">{summary.warn || 0} Warnings</Badge>
              <Badge cls="ok">{summary.pass || 0} Hardened Controls</Badge>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {[...r.findings]
              .sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status))
              .map((f) => (
                <div key={f.id} className="finding">
                  <div>
                    <Badge cls={ST[f.status][0]}>{ST[f.status][1]}</Badge>
                    <div className="small muted" style={{ marginTop: 4, fontFamily: "var(--mono)" }}>
                      OWASP {f.owasp}
                    </div>
                  </div>
                  <div>
                    <b>{f.title}</b>{" "}
                    <span className="small muted">
                      (Severity: <span style={{ textTransform: "uppercase" }}>{f.severity}</span>)
                    </span>
                    <div style={{ marginTop: 2, fontSize: 13.5 }}>{f.detail}</div>
                    {f.fix && (
                      <div className="fix">
                        <b>Remediation:</b> {f.fix}
                      </div>
                    )}
                  </div>
                </div>
              ))}
          </div>
        </>
      )}
    </div>
  );
}

const KINDS = {
  high_severity: "Critical & High Severity WAF Attack Detections",
  blocked_spike: "Blocked Request Volumetric Spike (DDoS / Brute Force)",
  rate_limit: "Adaptive Rate-Limit Zone Threshold Exceeded",
  origin_errors: "Backend Server Exception Surge (Origin 5xx Errors)",
  protection_reduced: "Firewall Defense State Downgraded (Blocking → Monitoring/Bypass)",
  deploy_failed: "Policy Compilation or Validation Failed during Reload",
  pipeline: "Telemetry Ingestion Pipeline Stalled or Erroring",
};

export function Alerts({ id, user }) {
  const [c, setC] = useState(null);
  const [hist, setHist] = useState([]);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);

  const dis = user.role === "analyst";

  const load = () =>
    Promise.all([api("GET", `/sites/${id}/alerts`), api("GET", `/sites/${id}/notifications`)])
      .then(([a, h]) => {
        setC(a);
        setHist(h);
      })
      .catch(setErr);

  useEffect(() => {
    load();
  }, [id]);

  if (!c) return err ? <Errors err={err} /> : <p className="muted center" style={{ padding: 24 }}>Loading alert rules…</p>;

  const kind = (k, patch) => setC({ ...c, kinds: { ...c.kinds, [k]: { ...c.kinds[k], ...patch } } });
  const go = async (fn, ok) => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      await fn();
      setMsg(ok);
      await load();
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <Errors err={err} />
      {msg && <div className="alert ok"><b>✓ Success:</b> {msg}</div>}

      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconBell size={18} style={{ color: "var(--accent)" }} />
            Real-Time Alert Dispatcher & Notification Rules
          </h2>
          <span className="small muted">SMTP / Webhook Delivery</span>
        </div>

        <label className="check" style={{ marginBottom: 14 }}>
          <input
            type="checkbox"
            disabled={dis}
            checked={c.enabled}
            onChange={(e) => setC({ ...c, enabled: e.target.checked })}
          />
          <b>Enable Active Dispatch for this Website</b>
        </label>

        <div className="row">
          <label>
            Security Operations Email (Pager / Mailing list)
            <input
              type="email"
              disabled={dis}
              value={c.email}
              onChange={(e) => setC({ ...c, email: e.target.value })}
              placeholder="soc@company.com"
            />
          </label>
          <label>
            Alert Cooldown Period (Minutes between notifications)
            <input
              type="number"
              disabled={dis}
              value={c.cooldown_minutes}
              onChange={(e) =>
                setC({ ...c, cooldown_minutes: parseInt(e.target.value || 15, 10) })
              }
            />
          </label>
        </div>

        <div style={{ marginTop: 12 }}>
          <label style={{ marginBottom: 8 }}>Incident Triggers & Thresholds</label>
          {Object.entries(KINDS).map(([k, label]) => (
            <div key={k} className="row" style={{ alignItems: "center", marginBottom: 6 }}>
              <label className="check" style={{ flex: "2 1 300px", margin: 0 }}>
                <input
                  type="checkbox"
                  disabled={dis}
                  checked={c.kinds[k].on}
                  onChange={(e) => kind(k, { on: e.target.checked })}
                />
                <span>{label}</span>
              </label>
              {"threshold" in c.kinds[k] && (
                <label style={{ margin: 0 }}>
                  Trigger when ≥{" "}
                  <input
                    type="number"
                    style={{ width: 85, display: "inline", margin: "0 6px" }}
                    disabled={dis}
                    value={c.kinds[k].threshold}
                    onChange={(e) =>
                      kind(k, { threshold: parseInt(e.target.value || 1, 10) })
                    }
                  />{" "}
                  events in 5m
                </label>
              )}
            </div>
          ))}
        </div>

        <p className="small muted" style={{ marginTop: 16 }}>
          Data Minimization: Alert emails contain incident aggregates and rule categories only,
          never raw request parameters or sensitive customer tokens. Bundled local testing inbox runs at{" "}
          <a href="http://127.0.0.1:8025" target="_blank" rel="noreferrer">
            127.0.0.1:8025 (Mailpit)
          </a>.
        </p>

        {!dis && (
          <div className="row end" style={{ marginTop: 14 }}>
            <button
              disabled={busy}
              onClick={() =>
                go(async () => {
                  const r = await api("POST", `/sites/${id}/alerts/test`);
                  if (!r.sent) {
                    throw Object.assign(
                      new Error("Test notification delivery failed: " + (r.notifications[0]?.error || "unknown")),
                      {}
                    );
                  }
                }, "Synthetic test incident alert dispatched successfully.")
              }
            >
              Dispatch Test Email
            </button>
            <button
              className="primary"
              disabled={busy}
              onClick={() => go(() => api("PUT", `/sites/${id}/alerts`, c), "Alert configuration applied.")}
            >
              Save Alert Policy
            </button>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconTerminal size={18} style={{ color: "var(--accent)" }} />
            Notification Dispatch Log
          </h2>
          <span className="small muted">Delivery History</span>
        </div>
        {hist.length === 0 ? (
          <p className="muted center" style={{ padding: 24 }}>No alert notifications dispatched yet.</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Incident Trigger</th>
                  <th>Destination</th>
                  <th>Delivery Status</th>
                  <th>Payload Summary</th>
                </tr>
              </thead>
              <tbody>
                {hist.map((h) => (
                  <tr key={h.id}>
                    <td className="small">{when(h.ts)}</td>
                    <td><b>{h.kind}</b></td>
                    <td><code>{h.destination}</code></td>
                    <td>
                      <Badge cls={h.status === "sent" ? "ok" : "bad"}>
                        {h.status.toUpperCase()}
                      </Badge>
                    </td>
                    <td className="small">{h.error || h.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
