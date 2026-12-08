"""Dedicated CSRF (Cross-Site Request Forgery) protection engine for CyberGuard.

Evaluates state-changing HTTP requests (POST, PUT, PATCH, DELETE) using:
- Origin header validation
- Referer header validation (supplementary when Origin is absent)
- Sec-Fetch-Site cross-site signal
- Session and cookie context awareness
- Optional application-integrated CSRF token validation (double-submit cookie / HMAC / expected token)
- SameSite cookie configuration for proxy responses

Designed as a modular engine with minimal integration points into validation,
NGINX/ModSecurity rendering, and the CyberGuard event pipeline.
"""
import hmac
import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
SAMESITE_MODES = ("off", "lax", "strict")

# Dedicated CyberGuard ModSecurity rule IDs for CSRF checks (1002000-1002099)
CSRF_RULE_IDS = {
    "trusted_origin": "1002009",
    "origin": "1002010",
    "referer": "1002011",
    "sec_fetch_site": "1002012",
    "token_missing": "1002013",
    "token_mismatch": "1002014",
    "cookie_context": "1002015",
}
CSRF_RULE_ID_SET = frozenset(CSRF_RULE_IDS.values())

ORIGIN_RE = re.compile(r"^https?://[a-z0-9](?:[a-z0-9.\-]{0,251}[a-z0-9])?(?::\d{1,5})?$")
TOKEN_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
SESSION_COOKIE_RE = re.compile(r"(?:^|[;\s])(?:session|sessionid|sid|phpsessid|jsessionid|connect\.sid|auth|csrf|xsrf)[^=]*=", re.I)


@dataclass(frozen=True)
class CsrfDecision:
    allowed: bool
    action: str          # "allowed" | "blocked" | "detected"
    status: int          # 200 or 403
    reason: str
    rule_id: str = None
    severity: str = "informational"
    checks: dict = field(default_factory=dict)


def _header(headers, name):
    target = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == target:
            return v if isinstance(v, str) else (v[0] if v else "")
    return ""


def normalize_origin(value):
    """Parse an Origin or Referer URL into normalized 'scheme://host[:port]' or 'null'/None."""
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.lower() == "null":
        return "null"
    sp = urllib.parse.urlsplit(raw)
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https") or not sp.hostname:
        return None
    host = sp.hostname.lower()
    try:
        port = sp.port
    except ValueError:
        return None
    return f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}"


def _host_from_origin(norm_origin):
    if not norm_origin or norm_origin == "null":
        return None
    return urllib.parse.urlsplit(norm_origin).hostname


def origin_matches_site(header_value, allowed_hostnames, trusted_origins=()):
    """Return True if header_value (Origin or Referer) belongs to the protected site or trusted origins."""
    norm = normalize_origin(header_value)
    if not norm or norm == "null":
        return False
    host = _host_from_origin(norm)
    allowed = {h.lower() for h in (allowed_hostnames or ())}
    if host in allowed:
        return True
    trusted = {normalize_origin(o) for o in (trusted_origins or ())} - {None, "null"}
    return norm in trusted


def _parse_cookies(cookie_header, cookies=None):
    jar = {}
    if cookie_header and isinstance(cookie_header, str):
        for part in cookie_header.split(";"):
            k, sep, v = part.strip().partition("=")
            if sep and k:
                jar[k.strip()] = v.strip()
    if isinstance(cookies, dict):
        for k, v in cookies.items():
            jar[str(k)] = str(v)
    return jar


def has_session_context(headers, cookies=None):
    """Return True when the request carries session/authentication cookies."""
    raw_cookie = _header(headers, "cookie")
    if raw_cookie and SESSION_COOKIE_RE.search(raw_cookie):
        return True
    jar = _parse_cookies(raw_cookie, cookies)
    return bool(jar)


def extract_csrf_token(headers, form_data=None, json_data=None, header_name="X-CSRF-Token"):
    """Extract a client-submitted CSRF token from standard headers or body fields."""
    for h in dict.fromkeys([header_name or "X-CSRF-Token", "X-CSRF-Token", "X-XSRF-TOKEN"]):
        val = _header(headers, h).strip()
        if val:
            return val
    for src in (form_data, json_data):
        if isinstance(src, dict):
            for k in ("_csrf", "csrf_token", "xsrf_token"):
                val = src.get(k)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return ""


def generate_hmac_token(secret, session_id):
    """Generate a deterministic HMAC-SHA256 CSRF token bound to a session identifier."""
    if not secret or not session_id:
        raise ValueError("secret and session_id are required")
    return hmac.new(secret.encode("utf-8"), str(session_id).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_csrf_token(submitted_token, expected_token=None, cookie_token=None, token_secret=None, session_id=None):
    """Verify a submitted CSRF token using constant-time comparison."""
    if not submitted_token or not isinstance(submitted_token, str):
        return False
    if expected_token and hmac.compare_digest(submitted_token, str(expected_token)):
        return True
    if cookie_token and hmac.compare_digest(submitted_token, str(cookie_token)):
        return True
    if token_secret and session_id:
        expected = generate_hmac_token(token_secret, session_id)
        if hmac.compare_digest(submitted_token, expected):
            return True
    return False


def evaluate_request(
    method,
    path,
    headers,
    site,
    policy,
    *,
    cookies=None,
    form_data=None,
    json_data=None,
    expected_token=None,
    token_secret=None,
    session_id=None,
    require_origin_with_cookie=False,
):
    """Evaluate an HTTP request against the site's CSRF protection policy."""
    m = (method or "GET").upper()
    if m not in STATE_CHANGING_METHODS:
        return CsrfDecision(True, "allowed", 200, f"Safe method {m} exempt from CSRF checks", checks={"method": m})

    if not getattr(policy, "csrf_protection", True) or getattr(policy, "mode", "blocking") == "disabled":
        return CsrfDecision(True, "allowed", 200, "CSRF protection is disabled for this site", checks={"method": m, "enabled": False})

    origin = _header(headers, "origin")
    referer = _header(headers, "referer")
    sec_fetch_site = _header(headers, "sec-fetch-site").strip().lower()
    jar = _parse_cookies(_header(headers, "cookie"), cookies)
    session_ctx = has_session_context(headers, cookies)

    trusted_origins = getattr(policy, "csrf_trusted_origins", ()) or ()
    token_cookie_name = getattr(policy, "csrf_token_cookie", "") or ""
    token_header_name = getattr(policy, "csrf_token_header", "X-CSRF-Token") or "X-CSRF-Token"

    cookie_token = jar.get(token_cookie_name, "") if token_cookie_name else ""
    submitted_token = extract_csrf_token(headers, form_data, json_data, header_name=token_header_name)
    token_integrated = bool(token_cookie_name or expected_token or (token_secret and session_id))
    token_valid = False
    if token_integrated and submitted_token:
        token_valid = verify_csrf_token(
            submitted_token,
            expected_token=expected_token,
            cookie_token=cookie_token or None,
            token_secret=token_secret,
            session_id=session_id,
        )

    checks = {
        "method": m,
        "path": path,
        "origin": origin or None,
        "referer": referer or None,
        "sec_fetch_site": sec_fetch_site or None,
        "has_session_cookie": session_ctx,
        "token_integrated": token_integrated,
        "token_valid": token_valid,
    }

    failure = None  # (rule_id, reason, severity)

    # 1. Origin header validation
    if origin:
        if not origin_matches_site(origin, site.allowed_hostnames, trusted_origins):
            failure = (CSRF_RULE_IDS["origin"], f"CSRF Protection: untrusted Origin header ({origin[:120]})", "high")

    # 2. Referer header validation (supplementary check when Origin is absent)
    elif referer:
        if not origin_matches_site(referer, site.allowed_hostnames, trusted_origins):
            failure = (CSRF_RULE_IDS["referer"], f"CSRF Protection: untrusted Referer header ({referer[:120]})", "high")

    # 3. Sec-Fetch-Site browser signal
    if not failure and sec_fetch_site == "cross-site":
        norm_o = normalize_origin(origin)
        trusted = {normalize_origin(o) for o in trusted_origins} - {None, "null"}
        if not norm_o or norm_o not in trusted:
            failure = (CSRF_RULE_IDS["sec_fetch_site"], "CSRF Protection: cross-site request indicated by Sec-Fetch-Site header", "high")

    # 4. Application-integrated CSRF token validation (when app exposes token/cookie context)
    if not failure and token_integrated:
        # Enforce token when app explicitly sets the CSRF cookie or server expects a token
        if cookie_token or expected_token or (token_secret and session_id):
            if not submitted_token:
                failure = (CSRF_RULE_IDS["token_missing"], "CSRF Protection: missing required CSRF token", "high")
            elif not token_valid:
                failure = (CSRF_RULE_IDS["token_mismatch"], "CSRF Protection: invalid or mismatched CSRF token", "high")

    # 5. Optional strict cookie-context check when both Origin and Referer are absent
    if not failure and require_origin_with_cookie and session_ctx and not origin and not referer and not token_valid:
        failure = (CSRF_RULE_IDS["cookie_context"], "CSRF Protection: state-changing request with session cookie missing Origin and Referer", "medium")

    if not failure:
        return CsrfDecision(True, "allowed", 200, "CSRF validation passed", checks=checks)

    rule_id, reason, severity = failure
    mode = getattr(policy, "mode", "blocking")
    if mode == "blocking":
        return CsrfDecision(False, "blocked", 403, reason, rule_id=rule_id, severity=severity, checks=checks)
    return CsrfDecision(True, "detected", 200, reason, rule_id=rule_id, severity=severity, checks=checks)


def samesite_cookie_directive(policy, tls=False):
    """Return the NGINX proxy_cookie_flags directive for SameSite cookie defence, or None."""
    if not getattr(policy, "csrf_protection", True) or getattr(policy, "mode", "blocking") == "disabled":
        return None
    ss = getattr(policy, "csrf_samesite", "lax")
    if ss not in ("lax", "strict"):
        return None
    flags = f"samesite={ss}"
    if tls and getattr(policy, "https", "off") == "redirect":
        flags = f"secure {flags}"
    return f"proxy_cookie_flags ~.* {flags};"


def _regex_escape_host(value):
    return re.escape(value.lower())


def render_modsec_csrf(site, policy):
    """Render deterministic ModSecurity v3 phase-1 CSRF protection rules for a protected site."""
    if not getattr(policy, "csrf_protection", True) or getattr(policy, "mode", "blocking") == "disabled":
        return []
    if site is None or not getattr(site, "allowed_hostnames", None):
        return []

    hosts_alt = "|".join(_regex_escape_host(h) for h in site.allowed_hostnames)
    allowed_origin_rx = rf"^https?://(?:{hosts_alt})(?::\d+)?$"
    allowed_referer_rx = rf"^https?://(?:{hosts_alt})(?::\d+)?(?:/|$)"

    trusted = [normalize_origin(o) for o in (getattr(policy, "csrf_trusted_origins", ()) or ())]
    trusted = [o for o in trusted if o and o != "null"]
    if trusted:
        trusted_alt = "|".join(re.escape(o) for o in trusted)
        allowed_origin_rx = rf"^(?:https?://(?:{hosts_alt})(?::\d+)?|{trusted_alt})$"
        allowed_referer_rx = rf"^(?:https?://(?:{hosts_alt})(?::\d+)?|{trusted_alt})(?:/|$)"

    lines = ["# CyberGuard CSRF Protection Engine (Origin, Referer, Sec-Fetch-Site, Token)"]
    if trusted:
        trusted_rx = rf"^(?:{'|'.join(re.escape(o) for o in trusted)})$"
        lines.append(
            f'SecRule REQUEST_HEADERS:Origin "@rx {trusted_rx}" '
            f'"id:{CSRF_RULE_IDS["trusted_origin"]},phase:1,pass,nolog,t:none,t:lowercase,setvar:tx.cg_csrf_trusted=1"'
        )

    # Rule 1002010: Untrusted Origin on state-changing methods
    lines.append(
        f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH|DELETE)$" '
        f'"id:{CSRF_RULE_IDS["origin"]},phase:1,deny,status:403,log,auditlog,severity:2,tag:\'attack-csrf\','
        f'msg:\'CSRF Protection: untrusted Origin header on state-changing request\','
        f'logdata:\'Origin=%{{REQUEST_HEADERS.Origin}}\',chain"'
    )
    lines.append(f'    SecRule REQUEST_HEADERS:Origin "!@rx {allowed_origin_rx}" "t:none,t:lowercase"')

    # Rule 1002011: Untrusted Referer when Origin is absent
    lines.append(
        f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH|DELETE)$" '
        f'"id:{CSRF_RULE_IDS["referer"]},phase:1,deny,status:403,log,auditlog,severity:2,tag:\'attack-csrf\','
        f'msg:\'CSRF Protection: untrusted Referer header on state-changing request\','
        f'logdata:\'Referer=%{{REQUEST_HEADERS.Referer}}\',chain"'
    )
    lines.append('    SecRule &REQUEST_HEADERS:Origin "@eq 0" "chain"')
    lines.append(f'    SecRule REQUEST_HEADERS:Referer "!@rx {allowed_referer_rx}" "t:none,t:lowercase"')

    # Rule 1002012: Sec-Fetch-Site: cross-site (skipped if Origin matched trusted_origins)
    lines.append(
        f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH|DELETE)$" '
        f'"id:{CSRF_RULE_IDS["sec_fetch_site"]},phase:1,deny,status:403,log,auditlog,severity:2,tag:\'attack-csrf\','
        f'msg:\'CSRF Protection: cross-site Sec-Fetch-Site header on state-changing request\','
        f'logdata:\'Sec-Fetch-Site=%{{REQUEST_HEADERS.Sec-Fetch-Site}}\',chain"'
    )
    if trusted:
        lines.append('    SecRule &TX:cg_csrf_trusted "@eq 0" "chain"')
    lines.append('    SecRule REQUEST_HEADERS:Sec-Fetch-Site "@streq cross-site" "t:none,t:lowercase"')

    # Rules 1002013/1002014: Optional double-submit cookie/header token check
    cookie_name = getattr(policy, "csrf_token_cookie", "") or ""
    header_name = getattr(policy, "csrf_token_header", "X-CSRF-Token") or "X-CSRF-Token"
    if cookie_name and TOKEN_NAME_RE.match(cookie_name) and TOKEN_NAME_RE.match(header_name):
        lines.append(
            f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH|DELETE)$" '
            f'"id:{CSRF_RULE_IDS["token_missing"]},phase:1,deny,status:403,log,auditlog,severity:2,tag:\'attack-csrf\','
            f'msg:\'CSRF Protection: missing CSRF token header for session cookie\','
            f'logdata:\'Cookie={cookie_name}\',chain"'
        )
        lines.append(f'    SecRule &REQUEST_COOKIES:{cookie_name} "@gt 0" "chain"')
        lines.append(f'    SecRule &REQUEST_HEADERS:{header_name} "@eq 0"')

        lines.append(
            f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH|DELETE)$" '
            f'"id:{CSRF_RULE_IDS["token_mismatch"]},phase:1,deny,status:403,log,auditlog,severity:2,tag:\'attack-csrf\','
            f'msg:\'CSRF Protection: mismatched CSRF token header\','
            f'logdata:\'Header={header_name}\',chain"'
        )
        lines.append(f'    SecRule &REQUEST_COOKIES:{cookie_name} "@gt 0" "chain"')
        lines.append(f'    SecRule REQUEST_HEADERS:{header_name} "!@streq %{{REQUEST_COOKIES.{cookie_name}}}" "t:none"')

    return lines


def build_csrf_event(
    site_id,
    method,
    path,
    client_ip,
    policy_version,
    policy_mode,
    decision,
    *,
    query="",
    user_agent="",
    event_id=None,
):
    """Build a normalized CyberGuard security event dict for a CSRF evaluation."""
    eid = event_id or f"csrf-{hashlib.sha1(f'{site_id}:{method}:{path}:{datetime.now(timezone.utc).isoformat()}'.encode()).hexdigest()[:24]}"
    rule_id = decision.rule_id or CSRF_RULE_IDS["origin"]
    return {
        "id": eid,
        "site_id": site_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "event_type": decision.action,
        "rule_id": rule_id,
        "rule_ids": [rule_id],
        "message": decision.reason,
        "severity": decision.severity,
        "category": "csrf",
        "score": 5 if decision.action in ("blocked", "detected") else 0,
        "method": (method or "POST")[:10],
        "path": (path or "/")[:300],
        "query": (query or "")[:300],
        "status": decision.status,
        "client_ip": (client_ip or "")[:45],
        "user_agent": (user_agent or "")[:150],
        "policy_version": policy_version,
        "mode": policy_mode,
        "data": (decision.checks.get("origin") or decision.checks.get("referer") or decision.checks.get("sec_fetch_site") or "")[:120],
    }
