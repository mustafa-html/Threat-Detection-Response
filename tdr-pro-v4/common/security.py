from __future__ import annotations
from typing import Optional, Tuple
from fastapi import Security, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt, time
from pydantic import BaseModel
from .config import settings

security = HTTPBearer()

class Principal(BaseModel):
    sub: str
    role: str  # 'analyst' or 'admin'
    exp: int
    iss: str
    aud: str

def _secrets_algs() -> Tuple[list[str], list[str]]:
    secrets = [s.strip() for s in settings.JWT_SECRETS.split(",") if s.strip()]
    return secrets, ["HS256"]

def issue_access_token(sub: str, role: str) -> str:
    return jwt.encode(
        {"sub": sub, "role": role, "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "exp": int(time.time()) + settings.ACCESS_TTL_SECONDS},
        settings.JWT_SECRETS.split(",")[0].strip(),
        algorithm="HS256",
    )

def issue_refresh_token(sub: str) -> str:
    return jwt.encode(
        {"sub": sub, "type": "refresh", "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "exp": int(time.time()) + settings.REFRESH_TTL_SECONDS},
        settings.JWT_SECRETS.split(",")[0].strip(),
        algorithm="HS256",
    )

def verify_token(credentials: HTTPAuthorizationCredentials = Security(security)) -> Principal:
    token = credentials.credentials
    secrets, algs = _secrets_algs()
    last_err = None
    for s in secrets:
        try:
            payload = jwt.decode(token, s, algorithms=algs, audience=settings.JWT_AUDIENCE, issuer=settings.JWT_ISSUER)
            return Principal(**payload)
        except Exception as e:
            last_err = e
            continue
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid token: {last_err}")

def require_role(p: Principal, role: str) -> None:
    levels = {"analyst": 1, "admin": 2}
    if levels.get(p.role, 0) < levels.get(role, 1):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
