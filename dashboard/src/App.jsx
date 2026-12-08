import React, { useEffect, useState } from "react";
import { api, setCsrf } from "./api.js";
import Overview, { Errors } from "./Overview.jsx";
import SiteDetail from "./SiteDetail.jsx";
import Coverage from "./Coverage.jsx";
import Account from "./Account.jsx";
import {
  Logo,
  IconGrid,
  IconChecks,
  IconUsers,
  IconUser,
  IconOut,
  IconShield,
  IconCpu,
  IconPulse,
  IconMoon,
  IconSun
} from "./icons.jsx";

function Login({ onLogin }) {
  const [f, setF] = useState({ email: "", password: "", code: "" });
  const [err, setErr] = useState(null);
  const [needCode, setNeed] = useState(false);

  const go = async (e) => {
    e.preventDefault();
    setErr(null);
    try {
      const r = await api("POST", "/auth/login", f);
      setCsrf(r.csrf);
      onLogin(r.user);
    } catch (x) {
      if (x.data?.error === "totp_required") {
        setNeed(true);
      } else {
        setErr(x);
      }
    }
  };

  return (
    <div className="login">
      <div className="loginbrand">
        <div className="brand" style={{ borderBottom: 0, padding: 0 }}>
          <Logo size={36} />
          <div className="brand-text">
            <span>CyberGuard</span>
            <span className="brand-tag">Next-Gen Web Application Firewall</span>
          </div>
        </div>
        <h1>Enterprise Edge Defense & Threat Intelligence</h1>
        <p>
          Continuous real-time threat neutralization. Every inbound payload is inspected
          against the OWASP Core Rule Set before reaching origin servers. Full audit
          traceability with instant zero-downtime policy rollbacks.
        </p>
      </div>
      <div className="loginform">
        <form onSubmit={go}>
          <h2>Firewall Console Sign In</h2>
          <p className="muted">Authenticate with your administrative credentials.</p>
          <label>
            Security Operator Email
            <input
              type="email"
              autoComplete="username"
              value={f.email}
              onChange={(e) => setF({ ...f, email: e.target.value })}
              required
            />
          </label>
          <label>
            Password
            <input
              type="password"
              autoComplete="current-password"
              value={f.password}
              onChange={(e) => setF({ ...f, password: e.target.value })}
              required
            />
          </label>
          {needCode && (
            <label>
              6-digit code from your authenticator app
              <input
                autoFocus
                inputMode="numeric"
                maxLength={6}
                value={f.code}
                onChange={(e) => setF({ ...f, code: e.target.value })}
              />
            </label>
          )}
          <Errors err={err} />
          <button className="primary" type="submit" style={{ width: "100%", marginTop: 8 }}>
            {needCode ? "Verify 2FA Token" : "Sign In to Console"}
          </button>
        </form>
      </div>
    </div>
  );
}

function AddSite({ close, done }) {
  const [f, setF] = useState({
    site_id: "",
    name: "",
    hostname: "",
    origin_host: "",
    origin_port: "443",
    origin_scheme: "https",
    owner_email: "",
    mode: "blocking",
  });
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const preset = (id, name, host) =>
    setF({
      ...f,
      site_id: id,
      name,
      hostname: host,
      origin_host: "origin",
      origin_port: "5000",
      origin_scheme: "http",
    });

  const go = async (e) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    const { mode, owner_email, ...site } = f;
    try {
      await api("POST", "/sites", {
        ...site,
        origin_port: parseInt(site.origin_port, 10),
        ...(owner_email ? { owner_email } : {}),
        policy: { mode },
      });
      done();
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal">
      <div className="card wide">
        <div className="card-header-bar">
          <h2>Register Protected Endpoint</h2>
          <button type="button" className="link" onClick={close}>✕</button>
        </div>
        <p className="muted">
          Quick-load vulnerable test app:{" "}
          <button type="button" className="link" onClick={() => preset("bank", "ZenithBank", "bank.localhost")}>
            ZenithBank demo
          </button>{" "}
          ·{" "}
          <button type="button" className="link" onClick={() => preset("shop", "ShopEasy", "shop.localhost")}>
            ShopEasy demo
          </button>{" "}
          ·{" "}
          <button type="button" className="link" onClick={() => preset("evil", "EvilSite", "evil.localhost")}>
            EvilSite demo
          </button>
        </p>
        <form onSubmit={go}>
          <div className="row">
            <label>
              Site Identifier (slug: a-z, 0-9, - _)
              <input value={f.site_id} onChange={set("site_id")} placeholder="e.g. core-api" required />
            </label>
            <label>
              Friendly Display Name
              <input value={f.name} onChange={set("name")} placeholder="e.g. Production Banking Portal" required />
            </label>
          </div>
          <label>
            Public Hostname (What clients & visitors resolve)
            <input value={f.hostname} onChange={set("hostname")} placeholder="e.g. api.example.com" required />
          </label>
          <div className="row">
            <label>
              Backend Origin Host
              <input value={f.origin_host} onChange={set("origin_host")} placeholder="origin or ip" required />
            </label>
            <label>
              Port
              <input value={f.origin_port} onChange={set("origin_port")} required />
            </label>
            <label>
              Protocol
              <select value={f.origin_scheme} onChange={set("origin_scheme")}>
                <option>https</option>
                <option>http</option>
              </select>
            </label>
          </div>
          <div className="row">
            <label>
              Initial Firewall Defense Mode
              <select value={f.mode} onChange={set("mode")}>
                <option value="blocking">Blocking (Active Enforcement - 403 Drop)</option>
                <option value="monitoring">Monitoring Only (Inspection & Audit Log)</option>
              </select>
            </label>
            <label>
              Assigned Owner Email (Optional)
              <input type="email" value={f.owner_email} onChange={set("owner_email")} placeholder="lead@company.com" />
            </label>
          </div>
          <p className="small">
            Anti-SSRF Protection: Origins on private IP ranges, loopback, or metadata addresses
            are automatically rejected unless explicitly allowlisted in administrative config.
          </p>
          <Errors err={err} />
          <div className="row end" style={{ marginTop: 12 }}>
            <button type="button" onClick={close}>Cancel</button>
            <button className="primary" disabled={busy}>
              {busy ? "Validating & Reloading Proxy…" : "Deploy & Enforce"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

function Users() {
  const [list, setList] = useState([]);
  const [err, setErr] = useState(null);
  const [ok, setOk] = useState(null);
  const [sites, setSites] = useState([]);
  const [f, setF] = useState({ email: "", password: "", role: "owner", site: "" });

  const load = () => api("GET", "/users").then(setList).catch(setErr);
  useEffect(() => {
    load();
    api("GET", "/sites").then(setSites).catch(() => {});
  }, []);

  const go = async (e) => {
    e.preventDefault();
    setErr(null);
    setOk(null);
    try {
      await api("POST", "/users", {
        email: f.email,
        password: f.password,
        role: f.role,
        site_ids: f.site ? [f.site] : [],
      });
      setOk("Security principal created successfully.");
      setF({ ...f, email: "", password: "" });
      load();
    } catch (x) {
      setErr(x);
    }
  };

  return (
    <main>
      <h1>Security Access Control</h1>
      <p className="muted">Manage role-based access control (RBAC) and permissions for firewall operators.</p>
      <div className="card">
        <h2>Provision New User</h2>
        <form onSubmit={go}>
          <div className="row">
            <label>
              Email Address
              <input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required />
            </label>
            <label>
              Password (12+ characters)
              <input
                type="password"
                autoComplete="new-password"
                value={f.password}
                onChange={(e) => setF({ ...f, password: e.target.value })}
                required
              />
            </label>
          </div>
          <div className="row">
            <label>
              Role & Permissions
              <select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
                <option value="owner">Website Owner (Tenant policy management)</option>
                <option value="analyst">Security Analyst (Read-only threat auditing)</option>
                <option value="admin">Platform Administrator (Global security control)</option>
              </select>
            </label>
            <label>
              Scope Website Access
              <select value={f.site} onChange={(e) => setF({ ...f, site: e.target.value })}>
                <option value="">— All Owned / Default —</option>
                {sites.map((s) => (
                  <option key={s.site_id} value={s.site_id}>
                    {s.name} ({s.hostname})
                  </option>
                ))}
              </select>
            </label>
          </div>
          <Errors err={err} />
          {ok && <div className="alert ok">{ok}</div>}
          <button className="primary" style={{ marginTop: 8 }}>Create User Principal</button>
        </form>
      </div>

      <div className="card">
        <h2>Authorized Operators</h2>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Operator</th>
                <th>Role</th>
                <th>Protected Scope</th>
              </tr>
            </thead>
            <tbody>
              {list.map((u) => (
                <tr key={u.id}>
                  <td><b>{u.email}</b></td>
                  <td>
                    <span className={`badge ${u.role === "admin" ? "bad" : u.role === "owner" ? "ok" : "neutral"}`}>
                      {u.role.toUpperCase()}
                    </span>
                  </td>
                  <td>{u.role === "admin" ? "Global (All Sites)" : u.sites.join(", ") || "None assigned"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </main>
  );
}

export default function App() {
  const [user, setUser] = useState(undefined);
  const [view, setView] = useState({ page: "overview" });
  const [adding, setAdding] = useState(false);
  const [tick, setTick] = useState(0);
  const [theme, setTheme] = useState("dark");

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
  };

  const refresh = () =>
    api("GET", "/auth/me")
      .then((r) => {
        setCsrf(r.csrf);
        setUser(r.user);
      })
      .catch(() => setUser(null));

  useEffect(() => {
    refresh();
  }, []);

  if (user === undefined) {
    return (
      <main style={{ display: "flex", alignItems: "center", justifyContent: "center", minHeight: "100vh" }}>
        <div style={{ textAlign: "center" }}>
          <Logo size={42} />
          <p style={{ marginTop: 12 }} className="muted">Initializing CyberGuard Defense Console…</p>
        </div>
      </main>
    );
  }

  if (!user) return <Login onLogin={setUser} />;

  const logout = async () => {
    try {
      await api("POST", "/auth/logout");
    } finally {
      setCsrf(null);
      setUser(null);
      setView({ page: "overview" });
    }
  };

  const ROLE = {
    admin: "Platform Administrator",
    owner: "Security Tenant Owner",
    analyst: "Security Analyst (Auditor)",
  };

  const nav = [
    ["overview", "Firewall Center", <IconGrid />],
    ["coverage", "OWASP Matrix", <IconChecks />],
    ...(user.role === "admin" ? [["users", "Access Control", <IconUsers />]] : []),
    ["account", "Security Creds", <IconUser />],
  ];

  const active = view.page === "site" ? "overview" : view.page;

  return (
    <div className="shell">
      <aside className="side">
        <div className="brand">
          <Logo size={32} />
          <div className="brand-text">
            <span>CyberGuard</span>
            <span className="brand-tag">Firewall Console</span>
          </div>
        </div>

        {/* Sidebar Engine Status Box */}
        <div className="side-engine-status">
          <div className="engine-status-row">
            <span className="engine-label">WAF Core</span>
            <span className="engine-val" style={{ color: "var(--ok)" }}>ONLINE</span>
          </div>
          <div className="engine-status-row">
            <span className="engine-label">Engine</span>
            <span className="engine-val">NGINX / ModSec3</span>
          </div>
          <div className="engine-status-row">
            <span className="engine-label">Ruleset</span>
            <span className="engine-val">CRS v3.3.4</span>
          </div>
        </div>

        <nav>
          {nav.map(([k, label, icon]) => (
            <button
              key={k}
              className={k === active ? "navb on" : "navb"}
              aria-current={k === active ? "page" : undefined}
              onClick={() => setView({ page: k })}
            >
              {icon}
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="who">
          <div className="user-card">
            <div className="user-avatar">
              {user.email.slice(0, 2).toUpperCase()}
            </div>
            <div>
              <div className="whoname">{user.email}</div>
              <div className="whorole">{ROLE[user.role] || user.role}</div>
            </div>
          </div>
          <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
            <button
              className="navb"
              style={{ flex: 1, padding: "7px 10px", fontSize: 12 }}
              onClick={toggleTheme}
              title="Toggle Light / Dark mode"
            >
              {theme === "dark" ? <IconSun size={15} /> : <IconMoon size={15} />}
              <span>{theme === "dark" ? "Light Mode" : "Dark Mode"}</span>
            </button>
            <button
              className="navb"
              style={{ padding: "7px 10px", fontSize: 12 }}
              onClick={logout}
              title="Sign Out"
            >
              <IconOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="page">
        {view.page === "overview" && (
          <Overview
            key={tick}
            user={user}
            open={(id, tab) => setView({ page: "site", id, tab })}
            addSite={() => setAdding(true)}
          />
        )}
        {view.page === "site" && (
          <SiteDetail
            key={view.id + (view.tab || "")}
            id={view.id}
            initialTab={view.tab}
            user={user}
            back={() => setView({ page: "overview" })}
          />
        )}
        {view.page === "users" && <Users />}
        {view.page === "coverage" && <Coverage user={user} />}
        {view.page === "account" && <Account user={user} refresh={refresh} />}
        {adding && (
          <AddSite
            close={() => setAdding(false)}
            done={() => {
              setAdding(false);
              setTick(tick + 1);
            }}
          />
        )}
      </div>
    </div>
  );
}
