from urllib.parse import parse_qs

from fastapi import HTTPException, Request
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Protected Application")

class ChangePasswordRequest(BaseModel):
    username: str
    new_password: str

class CreateUserRequest(BaseModel):
    username: str
    role: str

@app.post("/change-password")
def change_password(req: ChangePasswordRequest):
    return {"status": "success", "message": f"Пароль для {req.username} изменён"}

@app.post("/create-user")
def create_user(req: CreateUserRequest):
    return {"status": "success", "message": f"Пользователь {req.username} создан"}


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
