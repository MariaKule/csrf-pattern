"""Интеграционные тесты паттерна: Gateway + CSRF Service + Auth Service
+ Protected Application (сценарии угроз 1 и 2 из главы 1)."""
import pytest

from conftest import CSRF, cookie_header, login, sample, token_issued_in_past

SCENARIOS = {
    "scenario1_change_password": (
        "/change-password",
        {"username": "admin", "new_password": "hacked"}),
    "scenario2_create_admin": (
        "/create-user",
        {"username": "evil", "role": "admin"}),
}


def _victim(stack):
    """Легитимный пользователь: возвращает (клиент, session_id, токен)."""
    c = stack.gateway_client()
    assert login(c).status_code == 200
    return c, c.cookies.get("session_id"), c.cookies.get("XSRF-TOKEN")


def _attack_request(kind, stack, session, token, monkeypatch):
    """Возвращает (заголовки, ожидаемая причина блокировки).
    Заголовок Cookie задаётся вручную: так моделируется браузер жертвы,
    автоматически прикладывающий cookie к запросу с чужого сайта."""
    if kind == "no_token":
        return {}, "missing"
    if kind == "cookie_only":      # классическая CSRF-атака
        return {"Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": token})}, "missing"
    if kind == "header_only":
        return {"Cookie": cookie_header(session_id=session),
                "X-CSRF-Token": token}, "missing"
    if kind == "mismatch":
        other = CSRF.generate_token(session)
        return {"Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": token}),
                "X-CSRF-Token": other}, "mismatch"
    if kind == "foreign_session":  # токен, выданный другой сессии
        attacker = stack.gateway_client()
        assert login(attacker).status_code == 200
        foreign = attacker.cookies.get("XSRF-TOKEN")
        return {"Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": foreign}),
                "X-CSRF-Token": foreign}, "invalid"
    if kind == "expired":
        old = token_issued_in_past(monkeypatch, session, CSRF.TOKEN_TTL + 10)
        return {"Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": old}),
                "X-CSRF-Token": old}, "invalid"
    if kind == "garbage":
        return {"Cookie": cookie_header(session_id=session,
                                        **{"XSRF-TOKEN": "garbage"}),
                "X-CSRF-Token": "garbage"}, "invalid"
    raise ValueError(kind)


ATTACKS = ["no_token", "cookie_only", "header_only", "mismatch",
           "foreign_session", "expired", "garbage"]


@pytest.mark.parametrize("scenario", list(SCENARIOS))
@pytest.mark.parametrize("kind", ATTACKS)
def test_forged_request_is_blocked(stack, scenario, kind, monkeypatch):
    path, body = SCENARIOS[scenario]
    _, session, token = _victim(stack)
    headers, reason = _attack_request(kind, stack, session, token,
                                       monkeypatch)
    attacker_browser = stack.gateway_client()   # пустой набор cookie
    blocked0 = sample("gateway_csrf_blocked_total", reason=reason)
    proxied0 = sample("gateway_requests_total", target="app")

    r = attacker_browser.post(path, json=body, headers=headers)

    assert r.status_code == 403
    assert r.json()["detail"] == f"CSRF check failed: {reason}"
    assert sample("gateway_csrf_blocked_total",
                  reason=reason) == blocked0 + 1
    # запрос не дошёл до защищаемого приложения
    assert sample("gateway_requests_total", target="app") == proxied0


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_legitimate_request_passes(stack, scenario):
    path, body = SCENARIOS[scenario]
    c, _, token = _victim(stack)
    blocked0 = sum(sample("gateway_csrf_blocked_total", reason=r)
                   for r in ("missing", "mismatch", "invalid"))
    r = c.post(path, json=body, headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    assert r.json()["status"] == "success"
    blocked1 = sum(sample("gateway_csrf_blocked_total", reason=r)
                   for r in ("missing", "mismatch", "invalid"))
    assert blocked1 == blocked0            # ложных блокировок нет


def test_no_false_blocks_on_series_of_legitimate_requests(stack):
    c, _, token = _victim(stack)
    blocked0 = sum(sample("gateway_csrf_blocked_total", reason=r)
                   for r in ("missing", "mismatch", "invalid"))
    for i in range(100):
        path, body = list(SCENARIOS.values())[i % 2]
        r = c.post(path, json=body, headers={"X-CSRF-Token": token})
        assert r.status_code == 200
    blocked1 = sum(sample("gateway_csrf_blocked_total", reason=r)
                   for r in ("missing", "mismatch", "invalid"))
    assert blocked1 == blocked0


def test_safe_methods_do_not_require_token(stack):
    c = stack.gateway_client()
    assert c.get("/health").status_code == 200


def test_prelogin_token_not_valid_after_login(stack):
    """Токен привязан к сессии: токен до входа не подходит после входа."""
    c = stack.gateway_client()
    assert c.get("/auth/csrf").status_code == 200
    pre = c.cookies.get("XSRF-TOKEN")
    assert login(stack.gateway_client()).status_code == 200  # другой клиент
    assert c.post("/auth/login",
                  json={"username": "admin", "password": "password"},
                  headers={"X-CSRF-Token": pre}).status_code == 200
    session = c.cookies.get("session_id")
    r = c.post("/change-password",
               json=SCENARIOS["scenario1_change_password"][1],
               headers={"X-CSRF-Token": pre,
                        "Cookie": cookie_header(session_id=session,
                                                **{"XSRF-TOKEN": pre})})
    assert r.status_code == 403
    assert r.json()["detail"] == "CSRF check failed: invalid"


def test_fail_closed_when_csrf_service_down(stack):
    c, _, token = _victim(stack)
    stack.down.add("csrf-service")
    r = c.post("/change-password",
               json=SCENARIOS["scenario1_change_password"][1],
               headers={"X-CSRF-Token": token})
    assert r.status_code == 403
    assert r.json()["detail"] == "CSRF check failed: invalid"


def test_baseline_without_pattern_attack_succeeds(stack):
    """Без паттерна (прямой вызов Protected Application) поддельные
    запросы обоих сценариев выполняются."""
    c = stack.direct_client()
    for path, body in SCENARIOS.values():
        r = c.post(path, json=body)
        assert r.status_code == 200
        assert r.json()["status"] == "success"
