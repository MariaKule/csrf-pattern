"""Тесты Auth Service, Protected Application и точек /metrics."""
from conftest import login


def test_login_wrong_password(stack):
    c = stack.gateway_client()
    assert c.get("/auth/csrf").status_code == 200
    token = c.cookies.get("XSRF-TOKEN")
    r = c.post("/auth/login",
               json={"username": "admin", "password": "wrong"},
               headers={"X-CSRF-Token": token})
    assert r.status_code == 401


def test_login_without_token_is_blocked_by_gateway(stack):
    c = stack.gateway_client()
    r = c.post("/auth/login",
               json={"username": "admin", "password": "password"})
    assert r.status_code == 403


def test_login_cookie_attributes(stack):
    c = stack.gateway_client()
    r = login(c)
    assert r.status_code == 200
    headers = [v.lower() for k, v in r.headers.multi_items()
               if k.lower() == "set-cookie"]
    session = [h for h in headers if h.startswith("session_id=")][0]
    xsrf = [h for h in headers if h.startswith("xsrf-token=")][0]
    assert "httponly" in session and "samesite=lax" in session
    assert "httponly" not in xsrf and "samesite=lax" in xsrf


def test_protected_app_validates_body(stack):
    c = stack.direct_client()
    assert c.post("/change-password", json={}).status_code == 422
    assert c.post("/create-user", json={}).status_code == 422


def test_metrics_endpoints_expose_expected_names(stack):
    gw = stack.gateway_client().get("/metrics").text
    assert "gateway_csrf_blocked_total" in gw
    assert "gateway_requests_total" in gw
