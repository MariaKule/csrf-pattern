"""Модульные тесты токена CSRF Service."""
import time

import pytest
from fastapi.testclient import TestClient

from conftest import CSRF, histogram_count, sample, token_issued_in_past


def test_token_format():
    token = CSRF.generate_token("sess")
    random_part, timestamp, signature = token.split(".")
    assert len(random_part) == 32            # 16 байт в hex
    assert int(random_part, 16) >= 0
    assert timestamp.isdecimal()
    assert len(signature) == 64              # SHA-256 в hex
    assert abs(int(timestamp) - time.time()) < 5


def test_valid_token_accepted():
    assert CSRF.validate_token(CSRF.generate_token("sess"), "sess")


def test_tokens_are_unique():
    tokens = {CSRF.generate_token("sess") for _ in range(1000)}
    assert len(tokens) == 1000


def test_token_bound_to_session():
    token = CSRF.generate_token("session-A")
    assert not CSRF.validate_token(token, "session-B")


def test_empty_session_token_not_valid_for_real_session():
    token = CSRF.generate_token("")
    assert CSRF.validate_token(token, "")
    assert not CSRF.validate_token(token, "session-A")


def test_tampered_payload_rejected():
    random_part, timestamp, signature = CSRF.generate_token("s").split(".")
    forged = f"{'0' * 32}.{timestamp}.{signature}"
    assert not CSRF.validate_token(forged, "s")


def test_tampered_signature_rejected():
    random_part, timestamp, signature = CSRF.generate_token("s").split(".")
    flipped = ("0" if signature[0] != "0" else "1") + signature[1:]
    assert not CSRF.validate_token(f"{random_part}.{timestamp}.{flipped}", "s")


@pytest.mark.parametrize("bad", [
    "", "garbage", "a.b", "a.b.c.d", "a..c", "a.-5.c", "a.1.5.c",
    "a.12x.c", "...",
])
def test_malformed_tokens_rejected(bad):
    assert not CSRF.validate_token(bad, "s")


def test_expired_token_rejected(monkeypatch):
    monkeypatch.setattr(CSRF, "TOKEN_TTL", 60)
    # запас в 5 с, чтобы тест не зависел от смены секунды
    assert CSRF.validate_token(token_issued_in_past(monkeypatch, "s", 55), "s")
    assert not CSRF.validate_token(
        token_issued_in_past(monkeypatch, "s", 65), "s")


def test_default_ttl_is_3600():
    # значение по умолчанию из кода (обоснование источником — в тексте работы)
    assert CSRF.TOKEN_TTL == 3600


def test_token_endpoint_and_metrics():
    c = TestClient(CSRF.app)
    before = sample("csrf_tokens_issued_total")
    r = c.get("/token", headers={"X-Session-Id": "abc"})
    assert r.status_code == 200
    assert CSRF.validate_token(r.json()["token"], "abc")
    assert sample("csrf_tokens_issued_total") == before + 1


def test_validate_endpoint_and_metrics():
    c = TestClient(CSRF.app)
    good = CSRF.generate_token("abc")
    ok0 = sample("csrf_validations_total", result="valid")
    bad0 = sample("csrf_validations_total", result="invalid")
    h0 = histogram_count()
    assert h0 is not None, "гистограмма времени проверки не найдена"
    assert c.post("/validate",
                  json={"token": good, "session_id": "abc"}).status_code == 200
    assert c.post("/validate",
                  json={"token": good, "session_id": "zzz"}).status_code == 403
    assert sample("csrf_validations_total", result="valid") == ok0 + 1
    assert sample("csrf_validations_total", result="invalid") == bad0 + 1
    assert histogram_count() == h0 + 2


def test_validate_rejects_body_without_token():
    assert TestClient(CSRF.app).post("/validate", json={}).status_code == 422
