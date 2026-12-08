import React, { useState } from "react";
import { api } from "./api.js";
import { Errors } from "./Overview.jsx";
import { IconLock, IconShieldCheck } from "./icons.jsx";

export default function Account({ user, refresh }) {
  const [setup, setSetup] = useState(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);

  const go = async (fn, ok) => {
    setErr(null);
    setMsg(null);
    try {
      await fn();
      setMsg(ok);
      setCode("");
      setSetup(null);
      refresh();
    } catch (x) {
      setErr(x);
    }
  };

  return (
    <main style={{ maxWidth: 700 }}>
      <h1>Operator Security Credentials</h1>
      <p className="muted">Manage multi-factor authentication (MFA) and cryptographic keys for your console account.</p>

      <div className="card">
        <div className="card-header-bar">
          <h2>
            <IconLock size={18} style={{ color: "var(--accent)" }} />
            Two-Factor Authentication (TOTP / RFC 6238)
          </h2>
          <span className="small muted">Time-based one-time passwords</span>
        </div>

        <p className="muted small">
          Binds authentication to a hardware device or authenticator app (Google Authenticator,
          1Password, Bitwarden, Authy). Secrets are encrypted in the CyberGuard database using AES.
        </p>

        <Errors err={err} />
        {msg && <div className="alert ok"><b>✓ Success:</b> {msg}</div>}

        {user.totp_enabled ? (
          <div style={{ marginTop: 12 }}>
            <div className="alert ok" style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <IconShieldCheck size={20} />
              <span>Two-factor authentication is <b>ACTIVE & ENFORCED</b> for {user.email}.</span>
            </div>
            <label style={{ marginTop: 14 }}>
              To deactivate 2FA, enter a current 6-digit code:
              <input
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                maxLength={6}
                placeholder="123456"
              />
            </label>
            <button
              className="danger"
              style={{ marginTop: 6 }}
              onClick={() => go(() => api("POST", "/auth/2fa/disable", { code }), "Two-factor authentication disabled.")}
            >
              Deactivate Two-Factor Authentication
            </button>
          </div>
        ) : !setup ? (
          <div style={{ marginTop: 14 }}>
            <button
              className="primary"
              onClick={async () => {
                setErr(null);
                try {
                  setSetup(await api("POST", "/auth/2fa/setup"));
                } catch (x) {
                  setErr(x);
                }
              }}
            >
              Configure Two-Factor Authentication (TOTP)
            </button>
          </div>
        ) : (
          <div style={{ marginTop: 14, background: "var(--raised)", padding: 18, borderRadius: "var(--radius)", border: "1px solid var(--line)" }}>
            <b>Step 1: Enter Secret Key in Authenticator App</b>
            <p className="small muted" style={{ marginTop: 4 }}>
              In your authenticator app, select "Enter setup key manually" and paste this key:
            </p>
            <div
              style={{
                fontFamily: "var(--mono)",
                fontSize: 16,
                letterSpacing: 2,
                background: "var(--surface)",
                border: "1px solid var(--line-2)",
                padding: "10px 14px",
                borderRadius: "var(--radius)",
                marginBottom: 12,
                color: "var(--accent)",
              }}
            >
              {setup.secret}
            </div>

            <p className="small muted">
              Or import standard URI: <code className="small">{setup.uri}</code>
            </p>

            <b style={{ display: "block", marginTop: 14 }}>Step 2: Verify One-Time Token</b>
            <p className="small muted" style={{ marginTop: 4 }}>
              Enter the 6-digit verification code currently shown in your app:
            </p>
            <div style={{ display: "flex", gap: 10, alignItems: "center", marginTop: 8 }}>
              <input
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                style={{ width: 160, margin: 0 }}
              />
              <button
                className="primary"
                onClick={() =>
                  go(
                    () => api("POST", "/auth/2fa/enable", { code }),
                    "Two-factor authentication activated! Code required on next sign-in."
                  )
                }
              >
                Confirm & Activate
              </button>
            </div>
          </div>
        )}
      </div>
    </main>
  );
}
