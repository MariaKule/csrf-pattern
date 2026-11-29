"""Общие фикстуры: четыре сервиса загружаются в один процесс,
обращения между ними идут через ASGI без сети."""
import importlib.util
import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

ROOT = Path(__file__).resolve().parent.parent

# Переменные окружения нужно задать ДО импорта сервисов
os.environ["CSRF_SECRET_KEY"] = "test-secret-key"
os.environ["CSRF_SERVICE_URL"] = "http://csrf-service:8000"
os.environ["AUTH_SERVICE_URL"] = "http://auth-service:8000"
os.environ["PROTECTED_APP_URL"] = "http://protected-app:8000"

_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _load(name):
    path = ROOT / name / "main.py"
    spec = importlib.util.spec_from_file_location(
        "svc_" + name.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Модули загружаются один раз: повторная загрузка дублировала бы метрики
CSRF = _load("csrf-service")
AUTH = _load("auth-service")
APP = _load("protected-app")
GATEWAY = _load("api-gateway")


class RoutingTransport(httpx.AsyncBaseTransport):
    """Направляет запрос в нужное ASGI-приложение по имени хоста."""

    def __init__(self, apps, down):
        self._transports = {h: httpx.ASGITransport(app=a)
                            for h, a in apps.items()}
        self.down = down

    async def handle_async_request(self, request):
        host = request.url.host
        if host in self.down:
            raise httpx.ConnectError("service down", request=request)
        return await self._transports[host].handle_async_request(request)


class Stack:
    def __init__(self):
        self.down = set()
        self.apps = {"csrf-service": CSRF.app,
                     "auth-service": AUTH.app,
                     "protected-app": APP.app}

    def gateway_client(self):
        """Новый клиент со своим набором cookie (отдельный «браузер»)."""
        return TestClient(GATEWAY.app)

    def direct_client(self):
        """Прямое обращение к защищаемому приложению, минуя Gateway."""
        return TestClient(APP.app)


@pytest.fixture()
def stack(monkeypatch):
    s = Stack()
    transport = RoutingTransport(s.apps, s.down)

    def factory(*args, **kwargs):
        return _REAL_ASYNC_CLIENT(transport=transport)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    if hasattr(GATEWAY, "get_client"):       # версия Gateway с общим клиентом
        monkeypatch.setattr(GATEWAY, "get_client", lambda: factory())
    return s


def sample(name, **labels):
    """Текущее значение метрики (0, если её ещё нет)."""
    value = REGISTRY.get_sample_value(name, labels or None)
    return 0.0 if value is None else value


class _ShiftedTime:
    """Заменитель модуля time внутри csrf-service: часы сдвинуты на shift секунд."""

    def __init__(self, shift):
        self._shift = shift

    def time(self):
        import time as _t
        return _t.time() + self._shift

    def __getattr__(self, name):
        import time as _t
        return getattr(_t, name)


def token_issued_in_past(monkeypatch, session_id, age_seconds):
    """Выпускает токен «age_seconds секунд назад» штатной generate_token,
    не завися от внутреннего устройства подписи."""
    with monkeypatch.context() as m:
        m.setattr(CSRF, "time", _ShiftedTime(-age_seconds))
        return CSRF.generate_token(session_id)


def histogram_count():
    """Число наблюдений гистограммы времени проверки (имя ищется в реестре)."""
    for metric in REGISTRY.collect():
        if (metric.name.startswith("csrf_validation")
                and metric.name.endswith("seconds")):
            for smp in metric.samples:
                if smp.name.endswith("_count"):
                    return smp.value
    return None


def login(client, username="admin", password="password"):
    """Вход через Gateway: сначала токен до входа, затем POST /auth/login."""
    r = client.get("/auth/csrf")
    assert r.status_code == 200
    pre_token = client.cookies.get("XSRF-TOKEN")
    return client.post("/auth/login",
                       json={"username": username, "password": password},
                       headers={"X-CSRF-Token": pre_token})


def cookie_header(**cookies):
    return "; ".join(f"{k}={v}" for k, v in cookies.items())
