import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import { Badge } from "./charts.jsx";
import { Errors, when } from "./Overview.jsx";
import {
  IconShield,
  IconSliders,
  IconZap,
  IconFilter,
  IconLock,
  IconTerminal
} from "./icons.jsx";

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const Check = ({ label, hint, v, on, dis }) => (
  <label className="check">
    <input
      type="checkbox"
      checked={!!v}
      disabled={dis}
      onChange={(e) => on(e.target.checked)}
    />
    <span>
      <b>{label}</b>
      {hint && <span className="small muted"> — {hint}</span>}
    </span>
  </label>
);

export default function PolicyTab({ id, user, onSaved }) {
  const [rec, setRec] = useState(null);
  const [p, setP] = useState(null);
  const [tls, setTls] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [pem, setPem] = useState({ certificate: "", private_key: "" });

  const dis = user.role === "analyst";

  const load = () =>
    Promise.all([api("GET", `/sites/${id}/policy`), api("GET", `/sites/${id}/tls`)])
      .then(([r, t]) => {
        setRec(r);
        setP(r.config);
        setTls(t);
      })
      .catch(setErr);

  useEffect(() => {
    load();
  }, [id]);

  if (!p) return err ? <Errors err={err} /> : <p className="muted center" style={{ padding: 30 }}>Loading firewall policy configuration…</p>;

  const set = (k, v) => setP({ ...p, [k]: v });
  const row = (key, i, k, v) =>
    set(
      key,
      p[key].map((x, j) => (j === i ? { ...x, [k]: v } : x))
    );

  const save = async () => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      await api("PUT", `/sites/${id}/policy`, { ...p, expected_version: rec.version });
      setMsg("Policy successfully staged, validated via nginx -t, reloaded, and verified.");
      await load();
      onSaved && onSaved();
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  const cert = async (body) => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      setTls(await api("POST", `/sites/${id}/tls`, body));
      setMsg("Cryptographic certificate installed into proxy volume.");
      setPem({ certificate: "", private_key: "" });
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  const n = (k) => (e) => set(k, e.target.value === "" ? "" : parseInt(e.target.value, 10));

  return (
    <div>
      <Errors err={err} />
      {msg && <div className="alert ok"><b>✓ Success:</b> {msg}</div>}

      {/* Sensitivity & Anomaly Threshold */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconSliders size={18} style={{ color: "var(--accent)" }} />
            Threat Detection Sensitivity & Anomaly Scoring
          </h2>
          <span className="small muted">OWASP Core Rule Set Engine</span>
        </div>
        <div className="row">
          <label>
            Paranoia Level (Ruleset Depth)
            <select disabled={dis} value={p.paranoia_level} onChange={n("paranoia_level")}>
              <option value={1}>Level 1 — Baseline: Minimal false positives (Standard recommended)</option>
              <option value={2}>Level 2 — Stricter: Adds aggressive regex checks & sensitive keyword match</option>
              <option value={3}>Level 3 — Hardened: Advanced evasion heuristics; expect tuning needs</option>
              <option value={4}>Level 4 — Maximum Lockdown: Highest false-positive rate</option>
            </select>
          </label>
          <label>
            Inbound Anomaly Score Blocking Threshold (1–100)
            <input
              type="number"
              disabled={dis}
              value={p.anomaly_threshold}
              onChange={n("anomaly_threshold")}
            />
          </label>
        </div>
        <p className="small muted">
          Anomaly scoring sums threat weights across all matched rules in a single request transaction.
          A single critical rule match adds 5 points (default threshold: 5). Any request scoring ≥ threshold
          is immediately dropped with HTTP 403 in Blocking mode.
        </p>
      </div>

      {/* Adaptive Rate Limiting Engine */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconZap size={18} style={{ color: "var(--pur)" }} />
            Adaptive Rate Limiting Zones (Per-Client IP)
          </h2>
          <span className="small muted">Nginx limit_req Module</span>
        </div>
        <p className="small muted">
          Enforced even if WAF inspection is disabled. Throttled requests receive HTTP 429 with Retry-After header.
          Monitoring mode evaluates and logs matches as dry-run without throttling.
        </p>
        {p.rate_limits.map((r, i) => (
          <div className="listrow" key={i}>
            <label>
              Zone Name
              <input
                disabled={dis}
                value={r.name}
                onChange={(e) => row("rate_limits", i, "name", e.target.value)}
              />
            </label>
            <label>
              URI Path Prefix
              <input
                disabled={dis}
                value={r.path}
                onChange={(e) => row("rate_limits", i, "path", e.target.value)}
              />
            </label>
            <label>
              Max Requests / Min
              <input
                type="number"
                disabled={dis}
                value={r.per_minute}
                onChange={(e) => row("rate_limits", i, "per_minute", parseInt(e.target.value || 0, 10))}
              />
            </label>
            <label>
              Burst Allowance
              <input
                type="number"
                disabled={dis}
                value={r.burst}
                onChange={(e) => row("rate_limits", i, "burst", parseInt(e.target.value || 0, 10))}
              />
            </label>
            {!dis && (
              <button
                className="danger"
                style={{ padding: "8px 12px" }}
                onClick={() => set("rate_limits", p.rate_limits.filter((_, j) => j !== i))}
              >
                Remove
              </button>
            )}
          </div>
        ))}
        {!dis && p.rate_limits.length < 5 && (
          <button
            onClick={() =>
              set("rate_limits", [
                ...p.rate_limits,
                { name: "login", path: "/login", per_minute: 10, burst: 3 },
              ])
            }
          >
            + Add Rate Limit Rule
          </button>
        )}
      </div>

      {/* Rule Exclusions for False Positives */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconFilter size={18} style={{ color: "var(--accent)" }} />
            Targeted Rule Exclusions (False Positive Mitigation)
          </h2>
          <span className="small muted">Scoped ctl:ruleRemoveTargetById</span>
        </div>
        <p className="small muted">
          Keep exclusions narrow to preserve defense in depth. Specify the exact Rule ID and target parameter or path.
          Expired rules are automatically ignored during deterministic config rendering.
        </p>
        {p.exclusions.map((e, i) => (
          <div key={i} className="listrow">
            <label>
              CRS Rule ID
              <input
                disabled={dis}
                value={e.rule_id || ""}
                placeholder="e.g. 942100"
                onChange={(ev) => row("exclusions", i, "rule_id", ev.target.value)}
              />
            </label>
            <label>
              Path Scope
              <input
                disabled={dis}
                value={e.path || ""}
                placeholder="e.g. /search"
                onChange={(ev) => row("exclusions", i, "path", ev.target.value || null)}
              />
            </label>
            <label>
              Target Parameter
              <input
                disabled={dis}
                value={e.target || ""}
                placeholder="e.g. ARGS:q"
                onChange={(ev) => row("exclusions", i, "target", ev.target.value || null)}
              />
            </label>
            <label>
              Business Justification
              <input
                disabled={dis}
                value={e.reason || ""}
                placeholder="Why is this allowed?"
                onChange={(ev) => row("exclusions", i, "reason", ev.target.value)}
              />
            </label>
            <label>
              Expiration Date
              <input
                type="date"
                disabled={dis}
                value={e.expires || ""}
                onChange={(ev) => row("exclusions", i, "expires", ev.target.value || null)}
              />
            </label>
            <div className="small muted" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <span>{e.created_by ? `Authorized by ${e.created_by}` : "New Entry"}</span>
              {e.expires && e.expires < new Date().toISOString().slice(0, 10) && (
                <span style={{ color: "var(--bad)", fontWeight: 700 }}>STATUS: EXPIRED</span>
              )}
            </div>
            {!dis && (
              <button
                className="danger"
                style={{ padding: "8px 12px" }}
                onClick={() => set("exclusions", p.exclusions.filter((_, j) => j !== i))}
              >
                Delete
              </button>
            )}
          </div>
        ))}
        {!dis && (
          <button
            onClick={() =>
              set("exclusions", [
                ...p.exclusions,
                { rule_id: "", path: "/", target: null, reason: "", expires: null },
              ])
            }
          >
            + Add Targeted Exclusion
          </button>
        )}
      </div>

      {/* Protocol Hardening Suite */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconTerminal size={18} style={{ color: "var(--ok)" }} />
            HTTP Protocol & Information Disclosure Hardening
          </h2>
          <span className="small muted">Response Masking & Headers</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <Check
            dis={dis}
            label="Inject Standard Security Headers"
            hint="Enforces X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN, Referrer-Policy, and Permissions-Policy"
            v={p.security_headers}
            on={(v) => set("security_headers", v)}
          />
          <Check
            dis={dis}
            label="Generic 5xx Error Pages"
            hint="Prevents database stack trace disclosure by replacing origin 500/502/503/504 errors with generic masks"
            v={p.generic_errors}
            on={(v) => set("generic_errors", v)}
          />
          <Check
            dis={dis}
            label="Deep Outbound Response Inspection"
            hint="ModSecurity outbound inspection for leaked credentials, SQL error fragments, and sensitive keys (buffers response)"
            v={p.inspect_responses}
            on={(v) => set("inspect_responses", v)}
          />
        </div>

        <div style={{ marginTop: 18, paddingTop: 14, borderTop: "1px solid var(--line)" }}>
          <div className="row">
            <label>
              Maximum Request Body Size (MB)
              <input
                type="number"
                disabled={dis}
                value={Math.round((p.max_body_bytes / 1048576) * 100) / 100}
                onChange={(e) =>
                  set(
                    "max_body_bytes",
                    Math.max(1, Math.round(parseFloat(e.target.value || 1) * 1048576))
                  )
                }
              />
            </label>
          </div>
          <label style={{ marginTop: 8 }}>Permitted HTTP Request Methods (RFC Compliant)</label>
          <div className="row" style={{ marginTop: 4 }}>
            {METHODS.map((m) => (
              <Check
                key={m}
                dis={dis}
                label={m}
                v={p.allowed_methods.includes(m)}
                on={(v) =>
                  set(
                    "allowed_methods",
                    METHODS.filter((x) => (x === m ? v : p.allowed_methods.includes(x)))
                  )
                }
              />
            ))}
          </div>
        </div>
      </div>

      {/* Cross-Site Request Forgery (CSRF) Protection */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconShield size={18} style={{ color: "var(--accent)" }} />
            Cross-Site Request Forgery (CSRF) Protection
          </h2>
          <span className="small muted">Origin / Referer / Token / SameSite</span>
        </div>
        <Check
          dis={dis}
          label="Enable CSRF Protection"
          hint="Inspects POST, PUT, PATCH, and DELETE requests for cross-origin forgery using Origin, Referer, Sec-Fetch-Site, and optional token checks"
          v={p.csrf_protection !== false}
          on={(v) => set("csrf_protection", v)}
        />
        <div className="row" style={{ marginTop: 12 }}>
          <label>
            SameSite Cookie Defence
            <select
              disabled={dis || p.csrf_protection === false}
              value={p.csrf_samesite || "lax"}
              onChange={(e) => set("csrf_samesite", e.target.value)}
            >
              <option value="lax">Lax (Recommended baseline)</option>
              <option value="strict">Strict (Maximum cross-site cookie restriction)</option>
              <option value="off">Off (Leave origin Set-Cookie unchanged)</option>
            </select>
          </label>
          <label>
            Trusted Cross-Origin Origins (comma-separated, optional)
            <input
              disabled={dis || p.csrf_protection === false}
              value={(p.csrf_trusted_origins || []).join(", ")}
              placeholder="e.g. https://partner.example.com"
              onChange={(e) =>
                set(
                  "csrf_trusted_origins",
                  e.target.value
                    .split(",")
                    .map((x) => x.trim())
                    .filter(Boolean)
                )
              }
            />
          </label>
        </div>
        <div className="row">
          <label>
            Application CSRF Cookie Name (optional token integration)
            <input
              disabled={dis || p.csrf_protection === false}
              value={p.csrf_token_cookie || ""}
              placeholder="e.g. XSRF-TOKEN (leave blank if app does not expose a CSRF cookie)"
              onChange={(e) => set("csrf_token_cookie", e.target.value.trim())}
            />
          </label>
          <label>
            Application CSRF Header Name
            <input
              disabled={dis || p.csrf_protection === false}
              value={p.csrf_token_header || "X-CSRF-Token"}
              placeholder="X-CSRF-Token"
              onChange={(e) => set("csrf_token_header", e.target.value.trim() || "X-CSRF-Token")}
            />
          </label>
        </div>
      </div>

      {/* HTTPS / TLS Termination */}
      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconLock size={18} style={{ color: "var(--accent)" }} />
            Cryptographic Transport Security (TLS 1.2 / TLS 1.3)
          </h2>
          <span className="small muted">Public Listener :8443</span>
        </div>
        <p className="small">
          Installed Certificate:{" "}
          {tls?.installed ? (
            <>
              <Badge cls={tls.self_signed || tls.days_left < 14 ? "warn" : "ok"}>
                {tls.self_signed ? "SELF-SIGNED (TESTING)" : "VALID CA CERTIFICATE"}
              </Badge>
              <span className="muted" style={{ marginLeft: 8 }}>
                Expires in {tls.days_left} days · SANs: {tls.san.join(", ")}
              </span>
            </>
          ) : (
            <Badge cls="bad">NO CERTIFICATE INSTALLED</Badge>
          )}
        </p>

        <div className="row">
          <label>
            HTTPS Enforcement Mode
            <select
              disabled={dis || !tls?.installed}
              value={p.https}
              onChange={(e) =>
                setP({
                  ...p,
                  https: e.target.value,
                  hsts: e.target.value === "off" ? false : p.hsts,
                })
              }
            >
              <option value="off">Off (Insecure Plain HTTP Only)</option>
              <option value="optional">Optional (Both HTTP & HTTPS Accepted)</option>
              <option value="redirect">Strict Redirect (HTTP 301 Redirect to HTTPS)</option>
            </select>
          </label>
        </div>

        <Check
          dis={dis || p.https === "off"}
          label="Strict-Transport-Security (HSTS)"
          hint="Header instructs browsers to refuse plain HTTP connections for 1 year (max-age=31536000; includeSubDomains)"
          v={p.hsts}
          on={(v) => set("hsts", v)}
        />

        {user.role === "admin" && (
          <div style={{ marginTop: 14 }}>
            <button disabled={busy} onClick={() => cert({ mode: "self_signed" })}>
              Generate Local Self-Signed Cert (Testing)
            </button>
            <details style={{ marginTop: 12 }}>
              <summary>Install Custom Certificate Chain & Private Key (PEM format)</summary>
              <label style={{ marginTop: 8 }}>
                Certificate Chain (fullchain.pem)
                <textarea
                  value={pem.certificate}
                  onChange={(e) => setPem({ ...pem, certificate: e.target.value })}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                />
              </label>
              <label>
                Private Key (privkey.pem - encrypted at rest)
                <textarea
                  value={pem.private_key}
                  onChange={(e) => setPem({ ...pem, private_key: e.target.value })}
                  placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
                />
              </label>
              <button
                disabled={busy || !pem.certificate || !pem.private_key}
                onClick={() =>
                  cert({ certificate: pem.certificate, private_key: pem.private_key })
                }
              >
                Install PEM Certificate
              </button>
            </details>
          </div>
        )}
      </div>

      {/* Save & Deploy Trigger */}
      {!dis && (
        <div style={{ marginTop: 18, marginBottom: 24 }}>
          <button className="primary" disabled={busy} onClick={save} style={{ padding: "10px 24px", fontSize: 14 }}>
            {busy ? "Staging, Testing & Reloading Proxy…" : "Deploy & Apply Security Policy"}
          </button>
        </div>
      )}
      {dis && <p className="muted small">Read-only role: Operator cannot deploy policy modifications.</p>}
    </div>
  );
}
