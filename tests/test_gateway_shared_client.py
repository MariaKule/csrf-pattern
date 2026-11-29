"""Тесты версии Gateway с общим HTTP-клиентом (patches/gateway_shared_client.patch).
Без патча тесты пропускаются."""
import asyncio

import httpx
import pytest

from conftest import GATEWAY


def test_shared_client_does_not_keep_cookies():
    if not hasattr(GATEWAY, "make_client"):
        pytest.skip("патч с общим клиентом не применён")
    seen = []

    def handler(request):
        seen.append(request.headers.get("cookie"))
        return httpx.Response(
            200, headers=[("set-cookie", "session_id=A; Path=/")])

    async def go():
        client = GATEWAY.make_client(transport=httpx.MockTransport(handler))
        await client.get("http://auth-service:8000/x")
        await client.get("http://auth-service:8000/x")
        stored = len(client.cookies.jar)
        await client.aclose()
        return stored

    assert asyncio.run(go()) == 0       # cookie одного пользователя не хранятся
    assert seen == [None, None]         # и не подставляются в чужие запросы


def test_get_client_is_singleton():
    if not hasattr(GATEWAY, "get_client"):
        pytest.skip("патч с общим клиентом не применён")
    GATEWAY._client = None
    try:
        assert GATEWAY.get_client() is GATEWAY.get_client()
    finally:
        GATEWAY._client = None
