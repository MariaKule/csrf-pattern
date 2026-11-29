"""Добавляет в protected-app/main.py форм-эндпоинты /form/* без новых
зависимостей (разбор application/x-www-form-urlencoded вручную).
Запуск из корня репозитория: python3 tools/add_form_endpoints.py
Повторный запуск ничего не меняет."""
import pathlib
import sys

path = pathlib.Path("protected-app/main.py")
src = path.read_text(encoding="utf-8")
if "/form/change-password" in src:
    sys.exit("форм-эндпоинты уже есть, ничего не изменено")

header = ("from urllib.parse import parse_qs\n\n"
          "from fastapi import HTTPException, Request\n")
# импорты вставляются первой строкой, чтобы не зависеть от остального файла
src = header + src

src += '''

# Демонстрационные эндпоинты для HTML-формы (urlencoded): имитируют
# классическое веб-приложение, принимающее обычную межсайтовую форму.
async def _form(request: Request, *fields: str) -> dict:
    raw = (await request.body()).decode("utf-8", errors="replace")
    data = {k: v[0] for k, v in parse_qs(raw).items()}
    missing = [f for f in fields if f not in data]
    if missing:
        raise HTTPException(status_code=422,
                            detail=f"missing fields: {missing}")
    return data


@app.post("/form/change-password")
async def change_password_form(request: Request):
    data = await _form(request, "username", "new_password")
    return {"status": "success",
            "message": f"Пароль для {data['username']} изменён"}


@app.post("/form/create-user")
async def create_user_form(request: Request):
    data = await _form(request, "username", "role")
    return {"status": "success",
            "message": f"Пользователь {data['username']} создан"}
'''
path.write_text(src, encoding="utf-8")
print("добавлено: /form/change-password, /form/create-user")
