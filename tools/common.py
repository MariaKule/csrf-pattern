"""Общие функции скриптов стенда (Python 3, httpx)."""
import hashlib
import hmac
import math
import re
import time

import httpx

SCENARIOS = {
    "scenario1_change_password": (
        "/change-password", {"username": "admin", "new_password": "hacked"}),
    "scenario2_create_admin": (
        "/create-user", {"username": "evil", "role": "admin"}),
}
METRIC_RE = re.compile(
    r'^([a-zA-Z_:][\w:]*)(\{[^}]*\})?\s+([0-9.eE+\-]+|NaN|\+Inf)$')


def login(base):
    """Вход admin/password через Gateway. Возвращает (session_id, токен)."""
    with httpx.Client(base_url=base, timeout=10) as c:
        c.get("/auth/csrf").raise_for_status()
        pre = c.cookies.get("XSRF-TOKEN")
        r = c.post("/auth/login",
                   json={"username": "admin", "password": "password"},
                   headers={"X-CSRF-Token": pre})
        r.raise_for_status()
        return c.cookies.get("session_id"), c.cookies.get("XSRF-TOKEN")


def sign(secret, session_id, payload):
    msg = f"{session_id}!{payload}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def forge_token(secret, session_id, age_seconds):
    """Токен с корректной подписью и меткой времени age_seconds назад."""
    payload = f"{'a' * 32}.{int(time.time()) - age_seconds}"
    return f"{payload}.{sign(secret, session_id, payload)}"


def cookie_header(**cookies):
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def read_metrics(base):
    """Разбирает /metrics Gateway в словарь 'имя{метки}' -> значение."""
    text = httpx.get(base + "/metrics", timeout=10).text
    out = {}
    for line in text.splitlines():
        m = METRIC_RE.match(line)
        if m:
            out[m.group(1) + (m.group(2) or "")] = float(m.group(3))
    return out


def blocked_by_reason(metrics):
    res = {}
    for key, val in metrics.items():
        m = re.match(r'gateway_csrf_blocked_total\{reason="(\w+)"\}', key)
        if m:
            res[m.group(1)] = val
    return res


def percentile(values, p):
    """Перцентиль методом ближайшего ранга (values не обязательно отсортирован)."""
    if not values:
        return float("nan")
    s = sorted(values)
    k = max(0, min(len(s) - 1, math.ceil(p / 100 * len(s)) - 1))
    return s[k]
