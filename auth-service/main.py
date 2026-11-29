import os
import secrets
import httpx
from fastapi import Cookie, FastAPI, HTTPException, Response
from pydantic import BaseModel

app = FastAPI(title="Auth Service")
CSRF_URL = os.getenv("CSRF_SERVICE_URL", "http://csrf-service:8000")
USERS = {"admin": "password"}

class LoginRequest(BaseModel):
    username: str
    password: str

async def issue_token(response: Response, session_id: str):
    async with httpx.AsyncClient() as client:
        r = await client.get(f"{CSRF_URL}/token", headers={"X-Session-Id": session_id})
        r.raise_for_status()
        response.set_cookie(key="XSRF-TOKEN", value=r.json()["token"], httponly=False, samesite="lax")

@app.get("/auth/csrf")
async def get_csrf(response: Response, session_id: str = Cookie(default="")):
    await issue_token(response, session_id)
    return {"status": "ok"}

@app.post("/auth/login")
async def login(req: LoginRequest, response: Response):
    if USERS.get(req.username) != req.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    session_id = secrets.token_hex(16)
    await issue_token(response, session_id)
    response.set_cookie(key="session_id", value=session_id, httponly=True, samesite="lax")
    return {"status": "success", "message": "Logged in"}
