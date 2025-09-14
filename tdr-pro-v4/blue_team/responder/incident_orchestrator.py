from __future__ import annotations
import logging, re, orjson
from typing import Dict
from fastapi import FastAPI, HTTPException, Depends, Body
from fastapi.responses import PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from passlib.hash import bcrypt
from common.config import settings
from common.logging import configure_logging
from common.security import verify_token, require_role, Principal, issue_access_token, issue_refresh_token
from common.es_client import ESClient
from common.siem import send_to_splunk
from .models import Incident, IncidentState, Severity
from .db import init_db, SessionLocal, create_incident, update_incident_state, record_action, orm_count_by_state, create_user, get_user_by_email
from .actions import RateLimiter, abuseipdb_reputation, assert_public_ip, block_ip_effective, unblock_ip_effective

logger = logging.getLogger(__name__)
configure_logging(settings.LOG_LEVEL)

app = FastAPI(title="Incident Orchestrator (Secure v4)", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

REQ = Counter("orchestrator_requests_total", "Requests", ["endpoint"])
LAT = Histogram("orchestrator_latency_seconds", "Latency", ["endpoint"])
INC = Gauge("orchestrator_active_incidents", "Active incidents", ["state"])
AUTH_FAIL = Counter("orchestrator_auth_fail_total", "Auth failures")
BLOCKED = Gauge("orchestrator_blocked_ips", "Count of IPs in blocklist")

async def get_db() -> AsyncSession:
    async with SessionLocal() as s:
        yield s

async def get_redis() -> Redis:
    try:
        r = Redis.from_url(settings.REDIS_URL, decode_responses=True)
        await r.ping()
        return r
    except Exception:
        import fakeredis.aioredis
        return fakeredis.aioredis.FakeRedis(decode_responses=True)

@app.on_event("startup")
async def startup() -> None:
    await init_db()
    # Dev bootstrap user
    if settings.ENV == "dev" and settings.DEV_ADMIN_EMAIL and settings.DEV_ADMIN_PASSWORD:
        async with SessionLocal() as s:
            u = await get_user_by_email(s, settings.DEV_ADMIN_EMAIL)
            if not u:
                ph = bcrypt.hash(settings.DEV_ADMIN_PASSWORD)
                await create_user(s, settings.DEV_ADMIN_EMAIL, ph, "admin")
                logger.info("Bootstrapped admin user %s", settings.DEV_ADMIN_EMAIL)
    # ES ILM
    try:
        es = ESClient()
        await es.ensure_ilm()
        await es.close()
    except Exception as e:
        logger.warning("ES ILM init failed (non-fatal): %s", e)

@app.get("/health")
async def health(db: AsyncSession = Depends(get_db), r: Redis = Depends(get_redis)):
    await r.ping()
    await db.execute(select(func.strftime('%s','now')))
    return {"status":"ok"}

@app.get("/metrics")
async def metrics(p: Principal = Depends(verify_token)):
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

# ---------- Auth endpoints ----------
class RegisterBody(Incident.model_construct().__class__):  # hack to avoid extra import; not used for validation
    pass

from pydantic import BaseModel, EmailStr, Field
class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    role: str = Field(pattern="^(analyst|admin)$")

class UserLogin(BaseModel):
    email: EmailStr
    password: str

@app.post("/auth/register")
async def register(user: UserCreate, db: AsyncSession = Depends(get_db), p: Principal = Depends(verify_token)):
    require_role(p, "admin")
    if await get_user_by_email(db, user.email):
        raise HTTPException(409, "User exists")
    ph = bcrypt.hash(user.password)
    u = await create_user(db, user.email, ph, user.role)
    return {"id": u.id, "email": u.email, "role": u.role}

@app.post("/auth/login")
async def login(body: UserLogin, db: AsyncSession = Depends(get_db)):
    u = await get_user_by_email(db, body.email)
    if not u or not bcrypt.verify(body.password, u.password_hash):
        raise HTTPException(401, "Invalid credentials")
    access = issue_access_token(u.email, u.role)
    refresh = issue_refresh_token(u.email)
    return {"access_token": access, "refresh_token": refresh, "role": u.role}

@app.post("/auth/refresh")
async def refresh(token: str = Body(..., embed=True)):
    # For demo, we just validate signature/exp and issue new access.
    # In production, store refresh JTIs in Redis for revocation.
    from common.security import _secrets_algs
    secrets, algs = _secrets_algs()
    import jwt
    last_err = None
    for s in secrets:
        try:
            payload = jwt.decode(token, s, algorithms=algs, audience=settings.JWT_AUDIENCE, issuer=settings.JWT_ISSUER)
            if payload.get("type") != "refresh":
                raise HTTPException(400, "Not a refresh token")
            access = issue_access_token(payload["sub"], "analyst")  # role lookup omitted for brevity
            return {"access_token": access}
        except Exception as e:
            last_err = e
            continue
    raise HTTPException(401, f"Invalid refresh: {last_err}")

# ---------- Utility ----------
def sanitize_text(s: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]", "", s)
    s = s.replace("<","").replace(">","")
    return s

def validate_indicators(d: Dict[str, any]) -> Dict[str, any]:
    if len(d) > settings.INDICATOR_MAX_KEYS:
        raise HTTPException(413, "Too many indicator keys")
    b = orjson.dumps(d)
    if len(b) > settings.INDICATOR_MAX_BYTES:
        raise HTTPException(413, "Indicators too large")
    return d

# ---------- Incident endpoints ----------
@app.post("/incidents", response_model=Incident)
async def create_incident_ep(inc: Incident, db: AsyncSession = Depends(get_db), r: Redis = Depends(get_redis), p: Principal = Depends(verify_token)) -> Incident:
    REQ.labels("/incidents").inc()
    rl = RateLimiter(r, max_per_minute=30)
    if not await rl.allow(f"inc-create:{p.sub}"):
        raise HTTPException(429, "Too many incidents; try later")
    with LAT.labels("/incidents").time():
        inc.title = sanitize_text(inc.title)
        inc.description = sanitize_text(inc.description)
        inc.indicators = validate_indicators(inc.indicators)
        orm = await create_incident(db, actor=p.sub,
            title=inc.title, description=inc.description, source=inc.source,
            severity=inc.severity, indicators=inc.indicators)
        for s in IncidentState:
            count = await orm_count_by_state(db, s)
            INC.labels(s.value).set(count or 0)
        # SIEM fan-out (best-effort)
        try:
            es = ESClient()
            await es.index_doc(index=f"{settings.ES_INDEX_INCIDENTS}-now", doc={
                "id": orm.id, "title": orm.title, "state": orm.state.value,
                "severity": orm.severity.value, "source": orm.source, "indicators": orm.indicators, "actor": p.sub
            })
            await es.close()
        except Exception as e:
            logger.warning("Indexing to ES failed: %s", e)
        await send_to_splunk({"incident_id": orm.id, "title": orm.title, "severity": orm.severity.value})
        return Incident(id=orm.id, created_at=orm.created_at, updated_at=orm.updated_at,
                        state=orm.state, severity=orm.severity, title=orm.title,
                        description=orm.description, source=orm.source, indicators=orm.indicators)

@app.post("/incidents/{inc_id}/transition/{new_state}", response_model=Incident)
async def transition(inc_id: int, new_state: IncidentState, db: AsyncSession = Depends(get_db), p: Principal = Depends(verify_token)) -> Incident:
    if new_state in (IncidentState.contained, IncidentState.resolved):
        require_role(p, "admin")
    REQ.labels("/transition").inc()
    with LAT.labels("/transition").time():
        orm = await update_incident_state(db, inc_id, new_state, actor=p.sub)
        return Incident(id=orm.id, created_at=orm.created_at, updated_at=orm.updated_at,
                        state=orm.state, severity=orm.severity, title=orm.title,
                        description=orm.description, source=orm.source, indicators=orm.indicators)

@app.post("/incidents/{inc_id}/contain/block_ip/{ip}")
async def contain_block_ip(inc_id: int, ip: str, db: AsyncSession = Depends(get_db), r: Redis = Depends(get_redis), p: Principal = Depends(verify_token)):
    require_role(p, "admin")
    rl = RateLimiter(r, max_per_minute=30)
    if not await rl.allow(f"block:{ip}"):
        raise HTTPException(429, "rate limit")
    try:
        assert_public_ip(ip)
    except ValueError as ve:
        raise HTTPException(400, str(ve))
    rep = await abuseipdb_reputation(ip)
    act = await block_ip_effective(r, ip, 3600)
    BLOCKED.set(await r.dbsize())  # coarse signal; optionally compute exact count
    rec = await record_action(db, actor=p.sub, incident_id=inc_id, action="block_ip", target=ip, params={"reputation": rep})
    return {"status":"contained","action":act,"reputation":rep,"record_id":rec.id}

@app.post("/incidents/{inc_id}/rollback/block_ip/{ip}")
async def rollback_block_ip(inc_id: int, ip: str, db: AsyncSession = Depends(get_db), r: Redis = Depends(get_redis), p: Principal = Depends(verify_token)):
    require_role(p, "admin")
    act = await unblock_ip_effective(r, ip)
    rec = await record_action(db, actor=p.sub, incident_id=inc_id, action="unblock_ip", target=ip, params={})
    return {"status":"rolled_back","action":act,"record_id":rec.id}
