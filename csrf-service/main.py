import os
import time
import hmac
import hashlib
import secrets
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI(title="CSRF Service")
SECRET_KEY = os.getenv("CSRF_SECRET_KEY", "dev-only-secret").encode()
TOKEN_TTL = int(os.getenv("TOKEN_TTL", "3600"))

TOKENS_ISSUED = Counter("csrf_tokens_issued_total", "Total tokens issued")
VALIDATIONS = Counter("csrf_validations_total", "Total validations", ["result"])
VALIDATION_TIME = Histogram(
    "csrf_validations_seconds", "Validation time",
    buckets=(0.00001, 0.000025, 0.00005, 0.0001, 0.00025,
             0.0005, 0.001, 0.0025, 0.005, 0.01)
)

class ValidateRequest(BaseModel):
    token: str
    session_id: str

def generate_token(session_id: str) -> str:
    random_part = secrets.token_hex(16)
    timestamp = str(int(time.time()))
    payload = f"{random_part}.{timestamp}"
    message = f"{session_id}!{payload}".encode()
    signature = hmac.new(SECRET_KEY, message, hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"

def validate_token(token: str, session_id: str) -> bool:
    try:
        random_part, timestamp, signature = token.split(".")
    except ValueError:
        return False
    try:
        int(timestamp)
    except ValueError:
        return False
    payload = f"{random_part}.{timestamp}"
    message = f"{session_id}!{payload}".encode()
    expected = hmac.new(SECRET_KEY, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return False
    if int(time.time()) - int(timestamp) > TOKEN_TTL:
        return False
    return True

@app.get("/token")
def get_token(x_session_id: str = Header(default="")):
    TOKENS_ISSUED.inc()
    return {"token": generate_token(x_session_id)}

@app.post("/validate")
def validate(req: ValidateRequest):
    with VALIDATION_TIME.time():
        ok = validate_token(req.token, req.session_id)
        VALIDATIONS.labels("valid" if ok else "invalid").inc()
        if not ok:
            raise HTTPException(status_code=403, detail="Invalid or expired CSRF token")
        return {"valid": True}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
