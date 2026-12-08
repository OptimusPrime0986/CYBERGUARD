import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import { Badge } from "./charts.jsx";
import { Errors, when } from "./Overview.jsx";
import { IconChecks, IconShield, IconTerminal } from "./icons.jsx";

const V = {
  verified: ["ok", "VERIFIED BY TEST"],
  partial: ["warn", "PARTIAL COVERAGE"],
  failed: ["bad", "TEST FAILED"],
  not_verified: ["neutral", "NOT VERIFIED"],
  not_tested: ["neutral", "NOT TESTED YET"],
  no_waf_control: ["neutral", "NO WAF CONTROL"],
};

const T = {
  pass: "ok",
  fail: "bad",
  gap: "warn",
  skipped: "neutral",
  not_configured: "neutral",
};

export default function Coverage({ user }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("GET", "/coverage").then(setD).catch(setErr);
  }, []);

  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      setD(await api("POST", "/coverage/run"));
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  if (!d) return <main><Errors err={err} /><p className="muted center" style={{ padding: 40 }}>Loading OWASP Top 10 Coverage Matrix…</p></main>;

  return (
    <main>
      <div className="hud-bar">
        <div className="hud-left">
          <div className="hud-title-wrap">
            <IconChecks size={24} style={{ color: "var(--accent)" }} />
            <h1>OWASP Top 10:2025 Defense Matrix</h1>
          </div>
        </div>
        {user.role === "admin" && (
          <button className="primary" disabled={busy} onClick={run}>
            {busy ? "Executing Live Attack Tests…" : "Run Live Verification Tests"}
          </button>
        )}
      </div>

      <div className="alert warn">
        <b>Honest Security Boundary:</b> {d.note} No category is marked as "protected" merely because
        a rule is loaded in memory. The verdicts below are computed strictly from real HTTP attack requests
        executed against the live proxy during verification runs.
      </div>

      <Errors err={err} />

      <p className="small muted">
        {d.last_run.ts
          ? `Last test execution: ${when(d.last_run.ts)}; Endpoint modes at runtime: ${
              Object.entries(d.last_run.modes || {})
                .map(([k, v]) => `${k}=${v}`)
                .join(", ") || "n/a"
            }.`
          : "No verification test suite executed yet."}{" "}
        Tests send real exploit payloads to demo endpoints (register ZenithBank as <code>bank.localhost</code> and
        ShopEasy as <code>shop.localhost</code>) and burst requests to test rate limiting. Ensure sites are in <b>Blocking</b> mode.
      </p>

      <div className="card">
        <div className="card-header-bar">
          <h2>Verification Registry & Application Security Boundary</h2>
          <span className="small muted">OWASP 2025 Standard</span>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th style={{ width: 220 }}>OWASP Category</th>
                <th style={{ width: 170 }}>Empirical Verdict</th>
                <th>Firewall Defense Scope</th>
                <th style={{ width: 260 }}>Application-Level Responsibility</th>
              </tr>
            </thead>
            <tbody>
              {d.categories.map((c) => (
                <tr key={c.id} className="catrow">
                  <td>
                    <div style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--accent)" }}>
                      {c.id}
                    </div>
                    <b>{c.name}</b>
                  </td>
                  <td className="verdict">
                    <Badge cls={V[c.verdict][0]}>{V[c.verdict][1]}</Badge>
                  </td>
                  <td>
                    <div>
                      <b style={{ color: "var(--ok)" }}>Prevent:</b> {c.prevent}
                    </div>
                    <div style={{ marginTop: 2 }}>
                      <b style={{ color: "var(--flow)" }}>Detect:</b> {c.detect}
                    </div>
                    <div className="small muted" style={{ marginTop: 4 }}>
                      <b>Architectural Limit:</b> {c.limits}
                    </div>
                    {c.test_results.length > 0 && (
                      <ul className="tests" style={{ listStyle: "none", paddingLeft: 0, marginTop: 8 }}>
                        {c.test_results.map((t) => (
                          <li key={t.id} style={{ marginBottom: 4 }}>
                            <Badge cls={T[t.status]}>{t.status.toUpperCase()}</Badge>{" "}
                            <code>{t.id}</code>: <span className="small">{t.detail}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td className="small muted">
                    <b style={{ color: "var(--text)" }}>Must be fixed in code:</b>
                    <br />
                    {c.app_level}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </main>
  );
}
