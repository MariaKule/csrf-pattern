"""Тесты форм-эндпоинтов Protected Application
(patches/protected_form_endpoints.patch). Без патча тесты пропускаются."""
import pytest

from conftest import APP, login, sample

FORMS = {"/form/change-password": {"username": "admin", "new_password": "x"},
         "/form/create-user": {"username": "evil", "role": "admin"}}


def _has_forms():
    return any(getattr(r, "path", "") == "/form/change-password"
               for r in APP.app.routes)


@pytest.mark.parametrize("path", list(FORMS))
def test_form_direct_succeeds_without_pattern(stack, path):
    if not _has_forms():
        pytest.skip("патч форм-эндпоинтов не применён")
    r = stack.direct_client().post(path, data=FORMS[path])
    assert r.status_code == 200


@pytest.mark.parametrize("path", list(FORMS))
def test_form_via_gateway_blocked_without_token(stack, path):
    if not _has_forms():
        pytest.skip("патч форм-эндпоинтов не применён")
    victim = stack.gateway_client()
    assert login(victim).status_code == 200
    blocked0 = sample("gateway_csrf_blocked_total", reason="missing")
    # браузер жертвы прикладывает cookie, но заголовка X-CSRF-Token нет
    r = victim.post(path, data=FORMS[path])
    assert r.status_code == 403
    assert sample("gateway_csrf_blocked_total", reason="missing") == blocked0 + 1
