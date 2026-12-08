"""Tests for the CyberGuard CSRF protection engine, integration, events, and ShopEasy/EvilSite demo."""
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

import pytest
from werkzeug.test import Client

from cyberguard import alerts as al, csrf, events as ev, scanner
from cyberguard.alerts import AlertEngine
from cyberguard.deployer import Deployer
from cyberguard.render import render_release
from cyberguard.validation import Policy, ValidationError, validate_policy, validate_site
from .conftest import site
from .test_api import C, PW, world  # noqa: F401


def _site_obj(admin, sid="shop", host="shop.localhost"):
    return validate_site(site(sid, host), admin)


# ---------------- 1. CSRF Engine Logic ----------------
def test_safe_methods_always_allowed(admin):
    s = _site_obj(admin)
    p = Policy(mode="blocking", csrf_protection=True)
    for m in ("GET", "HEAD", "OPTIONS"):
        d = csrf.evaluate_request(m, "/orders", {"Origin": "http://evil.localhost:8000"}, s, p)
        assert d.allowed is True and d.action == "allowed" and d.status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_cross_origin_state_changing_modes(admin, method):
    s = _site_obj(admin)
    hdrs = {"Origin": "http://evil.localhost:8000", "Referer": "http://evil.localhost:8000/", "Cookie": "session=abc"}

    # Blocking mode -> 403 blocked
    d_blk = csrf.evaluate_request(method, "/buy", hdrs, s, Policy(mode="blocking", csrf_protection=True))
    assert (d_blk.allowed, d_blk.action, d_blk.status, d_blk.rule_id) == (False, "blocked", 403, "1002010")
    assert "untrusted Origin" in d_blk.reason

    # Monitoring-only mode -> allowed, detected event reason recorded
    d_mon = csrf.evaluate_request(method, "/buy", hdrs, s, Policy(mode="monitoring", csrf_protection=True))
    assert (d_mon.allowed, d_mon.action, d_mon.status, d_mon.rule_id) == (True, "detected", 200, "1002010")
    assert "untrusted Origin" in d_mon.reason

    # Disabled mode -> allowed without CSRF enforcement
    d_dis = csrf.evaluate_request(method, "/buy", hdrs, s, Policy(mode="disabled", csrf_protection=True))
    assert (d_dis.allowed, d_dis.action, d_dis.status) == (True, "allowed", 200)

    # Per-site CSRF toggle OFF -> allowed even when WAF mode is blocking
    d_off = csrf.evaluate_request(method, "/buy", hdrs, s, Policy(mode="blocking", csrf_protection=False))
    assert (d_off.allowed, d_off.action, d_off.status) == (True, "allowed", 200)


def test_origin_null_referer_and_sec_fetch_site_checks(admin):
    s = _site_obj(admin)
    p = Policy(mode="blocking", csrf_protection=True)

    # Origin: null (e.g. sandboxed iframe / data URL) is blocked
    d_null = csrf.evaluate_request("POST", "/buy", {"Origin": "null"}, s, p)
    assert d_null.status == 403 and d_null.rule_id == "1002010"

    # Missing Origin + untrusted Referer -> blocked by supplementary Referer check
    d_ref = csrf.evaluate_request("POST", "/buy", {"Referer": "http://evil.localhost:8000/attack"}, s, p)
    assert d_ref.status == 403 and d_ref.rule_id == "1002011"

    # Missing Origin + same-origin Referer -> allowed
    d_ok_ref = csrf.evaluate_request("POST", "/buy", {"Referer": "http://shop.localhost:8000/product?id=1"}, s, p)
    assert d_ok_ref.allowed is True and d_ok_ref.status == 200

    # Sec-Fetch-Site: cross-site without Origin/Referer -> blocked
    d_sfs = csrf.evaluate_request("POST", "/buy", {"Sec-Fetch-Site": "cross-site"}, s, p)
    assert d_sfs.status == 403 and d_sfs.rule_id == "1002012"


def test_legitimate_requests_and_trusted_origins_not_blocked(admin):
    s = _site_obj(admin)
    p = Policy(mode="blocking", csrf_protection=True, csrf_trusted_origins=("https://partner.example.com",))

    # Same-origin browser POST
    assert csrf.evaluate_request("POST", "/buy", {"Origin": "http://shop.localhost:8000"}, s, p).allowed is True

    # Explicitly trusted cross-origin request (even with Sec-Fetch-Site: cross-site)
    assert csrf.evaluate_request(
        "POST", "/api/webhook",
        {"Origin": "https://partner.example.com", "Sec-Fetch-Site": "cross-site"},
        s, p,
    ).allowed is True

    # Stateless non-browser API client without Origin/Referer/Cookie
    assert csrf.evaluate_request("POST", "/api/items", {"Content-Type": "application/json"}, s, p).allowed is True


def test_csrf_token_integration_double_submit_and_hmac(admin):
    s = _site_obj(admin)
    p = Policy(mode="blocking", csrf_protection=True, csrf_token_cookie="XSRF-TOKEN", csrf_token_header="X-CSRF-Token")
    same_origin = {"Origin": "http://shop.localhost:8000", "Cookie": "session=s1; XSRF-TOKEN=tok-123"}

    # Missing token when CSRF cookie is present -> blocked
    d_miss = csrf.evaluate_request("POST", "/buy", same_origin, s, p)
    assert d_miss.status == 403 and d_miss.rule_id == "1002013"

    # Mismatched token -> blocked
    d_bad = csrf.evaluate_request("POST", "/buy", {**same_origin, "X-CSRF-Token": "wrong"}, s, p)
    assert d_bad.status == 403 and d_bad.rule_id == "1002014"

    # Matching token -> allowed
    d_ok = csrf.evaluate_request("POST", "/buy", {**same_origin, "X-CSRF-Token": "tok-123"}, s, p)
    assert d_ok.allowed is True and d_ok.checks["token_valid"] is True

    # HMAC session-bound token integration
    secret = "app-shared-secret"
    tok = csrf.generate_hmac_token(secret, "sess-42")
    d_hmac = csrf.evaluate_request(
        "POST", "/buy", {"Origin": "http://shop.localhost:8000", "X-CSRF-Token": tok},
        s, Policy(mode="blocking", csrf_protection=True),
        token_secret=secret, session_id="sess-42",
    )
    assert d_hmac.allowed is True and d_hmac.checks["token_valid"] is True


# ---------------- 2. Policy Validation & Rendering ----------------
@pytest.mark.parametrize("bad", [
    {"csrf_protection": "yes"},
    {"csrf_samesite": "invalid"},
    {"csrf_trusted_origins": ["ftp://evil.com"]},
    {"csrf_trusted_origins": ["http://a.com"] * 11},
    {"csrf_token_cookie": "bad cookie!"},
    {"csrf_token_header": "bad header;"},
])
def test_csrf_policy_validation_rejects_invalid_inputs(bad):
    with pytest.raises(ValidationError):
        validate_policy(bad)


def test_render_csrf_modsec_and_samesite_isolation(admin):
    s_shop = _site_obj(admin, "shop", "shop.localhost")
    s_bank = _site_obj(admin, "bank", "bank.localhost")

    files = render_release(
        1, "/r",
        {
            "shop": (s_shop, Policy(mode="blocking", csrf_protection=True, csrf_samesite="strict"), 1),
            "bank": (s_bank, Policy(mode="blocking", csrf_protection=False), 1),
        },
    )
    shop_modsec = files["modsec/shop.conf"]
    bank_modsec = files["modsec/bank.conf"]
    assert "id:1002010" in shop_modsec and "attack-csrf" in shop_modsec and "SecRuleEngine On" in shop_modsec
    assert "proxy_cookie_flags ~.* samesite=strict;" in files["nginx/10-site-shop.conf"]
    assert "1002010" not in bank_modsec and "SecRuleEngine On" in bank_modsec
    assert "proxy_cookie_flags" not in files["nginx/10-site-bank.conf"]

    # Monitoring mode keeps DetectionOnly
    mon = render_release(2, "/r", {"shop": (s_shop, Policy(mode="monitoring", csrf_protection=True), 1)})
    assert "id:1002010" in mon["modsec/shop.conf"] and "SecRuleEngine DetectionOnly" in mon["modsec/shop.conf"]

    # Disabled mode omits modsec file and SameSite cookie flag
    dis = render_release(3, "/r", {"shop": (s_shop, Policy(mode="disabled", csrf_protection=True), 1)})
    assert "modsec/shop.conf" not in dis and "proxy_cookie_flags" not in dis["nginx/10-site-shop.conf"]


# ---------------- 3. Per-Site API Controls & Rollback ----------------
def test_per_site_csrf_toggle_isolation_and_rollback(world):
    o1 = world["login"]("own1@x.io")
    adm = world["adm"]

    # Initial state has CSRF enabled independently on shop and blog
    assert o1.req("GET", "/sites/shop/protection").get_json()["csrf_protection"] is True
    assert adm.req("GET", "/sites/blog/protection").get_json()["csrf_protection"] is True

    # Toggle CSRF OFF only on shop via /protection without altering mode
    r = o1.req("PUT", "/sites/shop/protection", {"csrf_protection": False, "expected_version": 1})
    j = r.get_json()
    assert r.status_code == 200 and j["csrf_protection"] is False and j["effective_mode"] == "blocking"
    assert any("CSRF protection is turned OFF" in w for w in o1.req("GET", "/sites/shop").get_json()["warnings"])

    # Blog remains unaffected (CSRF ON)
    assert adm.req("GET", "/sites/blog/protection").get_json()["csrf_protection"] is True

    # Analyst cannot toggle CSRF; cross-tenant owner gets 404
    assert world["login"]("ana@x.io").req("PUT", "/sites/shop/protection", {"csrf_protection": True, "expected_version": 2}).status_code == 403
    assert world["login"]("own2@x.io").req("PUT", "/sites/shop/protection", {"csrf_protection": True, "expected_version": 2}).status_code == 404

    # Policy rollback restores CSRF ON (v1 -> v3)
    rb = o1.req("POST", "/sites/shop/policy/rollback", {"to_version": 1, "expected_version": 2})
    assert rb.status_code == 200 and rb.get_json()["csrf_protection"] is True and rb.get_json()["effective_version"] == 3


# ---------------- 4. Event Ingestion & Alert Reuse ----------------
def test_csrf_audit_events_ingested_and_filtered_and_alerts_reused(env, tmp_path):
    dep, eng, store, _ = env
    dep.register_site("a", site("shop", "shop.localhost"), {"mode": "blocking", "csrf_protection": True})
    d = tmp_path / "logs"
    d.mkdir()
    ing = ev.Ingestor(store, d)

    now = datetime.now(timezone.utc)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    acc = json.dumps({"t": iso, "host": "shop.localhost", "site": "shop", "ver": "1", "mode": "blocking", "rid": "c1", "method": "POST", "uri": "/buy", "status": 403, "up": "-", "rt": "0.002", "ip": "198.51.100.7"})
    aud = json.dumps({
        "transaction": {
            "unique_id": "c1",
            "client_ip": "198.51.100.7",
            "time_stamp": now.strftime("%a %b %d %H:%M:%S %Y"),
            "request": {"method": "POST", "uri": "/buy", "headers": {"Host": "shop.localhost", "Origin": "http://evil.localhost:8000"}},
            "response": {"http_code": 403},
            "messages": [{"message": "CSRF Protection: untrusted Origin header on state-changing request", "details": {"ruleId": "1002010", "severity": "2", "tags": ["attack-csrf"], "data": "Origin=http://evil.localhost:8000"}}],
        }
    })
    (d / "access.jsonl").write_text(acc + "\n")
    (d / "audit.jsonl").write_text(aud + "\n")
    ing.run_once()

    items = ev.list_events(store, "shop", {"category": "csrf"})["items"]
    assert len(items) == 1
    e = items[0]
    assert (e["site_name"], e["event_type"], e["category"], e["method"], e["path"], e["client_ip"], e["mode"]) == (
        "Shop", "blocked", "csrf", "POST", "/buy", "198.51.100.7", "blocking"
    )
    assert "untrusted Origin" in e["message"]

    # Record monitoring-mode CSRF events directly and verify existing AlertEngine fires
    sent = []
    store.kv_set("alerts:shop", al.validate_settings({"enabled": True, "email": "soc@example.com", "kinds": {"high_severity": {"on": True, "threshold": 3}}}))
    ae = AlertEngine(store, lambda to, sub, body: sent.append((to, sub, body)))
    s_obj = validate_site(site("shop", "shop.localhost"), dep.admin)
    for i in range(3):
        dec = csrf.evaluate_request("POST", "/buy", {"Origin": "http://evil.localhost:8000"}, s_obj, Policy(mode="monitoring", csrf_protection=True))
        ev.record_csrf_event(store, "shop", dec, method="POST", path="/buy", client_ip="198.51.100.8", policy_version=1, mode="monitoring", event_id=f"m{i}")
    ae.run_once()
    assert len(sent) == 1 and "critical/high firewall detections" in sent[0][1]


# ---------------- 5. ShopEasy + EvilSite Attack Demonstration ----------------
def test_shopeasy_evilsite_csrf_demonstration_across_modes(env):
    dep, _, store, _ = env
    dep.register_site("a", site("shop", "shop.localhost"), {"mode": "blocking", "csrf_protection": True})

    os.environ.setdefault("CG_ORIGIN_LOG", tempfile.mkdtemp() + "/r.jsonl")
    origin_dir = os.path.join(os.path.dirname(__file__), "..", "..", "origin")
    if origin_dir not in sys.path:
        sys.path.insert(0, origin_dir)
    import wsgi, shop

    shop.seed()
    client = Client(wsgi.application)

    # 1. EvilSite page renders forged POST targeting ShopEasy /buy (even when NGINX strips :8000 from Host)
    evil_html = client.get("/", headers={"Host": "evil.localhost:8000"}).get_data(as_text=True)
    assert "EvilSite" in evil_html and "http://shop.localhost:8000/buy" in evil_html
    evil_html_noport = client.get("/", headers={"Host": "evil.localhost"}).get_data(as_text=True)
    assert "http://shop.localhost:8000/buy" in evil_html_noport

    # 2. Log into ShopEasy as carol and keep session active
    r_login = client.post("/login", data={"username": "carol", "password": "carol123"}, headers={"Host": "shop.localhost:8000"})
    assert r_login.status_code == 302
    orders_before = client.get("/orders", headers={"Host": "shop.localhost:8000"}).get_data(as_text=True)
    assert "CSRF Demo Unauthorized Order" not in orders_before

    s_obj = validate_site(site("shop", "shop.localhost"), dep.admin)
    attack_headers = {"Host": "shop.localhost:8000", "Origin": "http://evil.localhost:8000", "Referer": "http://evil.localhost:8000/", "Cookie": "session=carol"}

    # 3a. Blocking mode -> CyberGuard blocks invalid CSRF request with 403; origin not touched
    d1 = csrf.evaluate_request("POST", "/buy", attack_headers, s_obj, dep.policy_of("shop"))
    assert d1.status == 403 and d1.allowed is False
    ev.record_csrf_event(store, "shop", d1, method="POST", path="/buy", client_ip="127.0.0.1", policy_version=1, mode="blocking", event_id="demo-blk")
    assert "CSRF Demo Unauthorized Order" not in client.get("/orders", headers={"Host": "shop.localhost:8000"}).get_data(as_text=True)

    # 3b. Monitoring-only mode -> request allowed through to ShopEasy AND detected event generated
    dep.set_policy("a", "shop", {"mode": "monitoring", "csrf_protection": True}, 1)
    d2 = csrf.evaluate_request("POST", "/buy", attack_headers, s_obj, dep.policy_of("shop"))
    assert d2.allowed is True and d2.action == "detected"
    ev.record_csrf_event(store, "shop", d2, method="POST", path="/buy", client_ip="127.0.0.1", policy_version=2, mode="monitoring", event_id="demo-mon")
    r_mon = client.post("/buy", data={"item": "CSRF Demo Unauthorized Order", "total": "499.00"}, headers=attack_headers)
    assert r_mon.status_code == 302
    assert "CSRF Demo Unauthorized Order" in client.get("/orders", headers={"Host": "shop.localhost:8000"}).get_data(as_text=True)

    # 3c. Disabled mode -> CyberGuard CSRF does not block, attack succeeds
    shop.seed()
    client.post("/login", data={"username": "carol", "password": "carol123"}, headers={"Host": "shop.localhost:8000"})
    dep.set_policy("a", "shop", {"mode": "disabled", "csrf_protection": True}, 2)
    d3 = csrf.evaluate_request("POST", "/buy", attack_headers, s_obj, dep.policy_of("shop"))
    assert d3.allowed is True and d3.action == "allowed"
    r_dis = client.post("/buy", data={"item": "CSRF Demo Unauthorized Order", "total": "499.00"}, headers=attack_headers)
    assert r_dis.status_code == 302
    assert "CSRF Demo Unauthorized Order" in client.get("/orders", headers={"Host": "shop.localhost:8000"}).get_data(as_text=True)

    # Verify CSRF events appear in dashboard events query
    all_csrf = ev.list_events(store, "shop", {"category": "csrf"})["items"]
    assert {e["event_type"] for e in all_csrf} == {"blocked", "detected"}
