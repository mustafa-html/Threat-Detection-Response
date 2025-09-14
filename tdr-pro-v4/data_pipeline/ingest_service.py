from __future__ import annotations
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, IPvAnyAddress
from redis.asyncio import Redis
from common.config import settings

app = FastAPI(title="TDR Ingestion Service", version="1.0.0")

async def get_redis() -> Redis:
    try:
        r = Redis.from_url(settings.REDIS_URL, decode_responses=True)
        await r.ping()
        return r
    except Exception:
        import fakeredis.aioredis
        return fakeredis.aioredis.FakeRedis(decode_responses=True)

class AuthEvent(BaseModel):
    src_ip: IPvAnyAddress
    user: str = Field(min_length=1, max_length=128)
    ok: bool

class HttpEvent(BaseModel):
    user: str = Field(min_length=1, max_length=128)
    dest: str = Field(min_length=3, max_length=255)
    bytes: int = Field(ge=0)

class NetflowEvent(BaseModel):
    src_host: str
    dst_host: str
    proto: str

@app.post("/ingest/auth")
async def ingest_auth(ev: AuthEvent):
    r = await get_redis()
    await r.xadd("auth", {"src_ip": str(ev.src_ip), "user": ev.user, "ok": "1" if ev.ok else "0"})
    return {"status":"ok"}

@app.post("/ingest/http")
async def ingest_http(ev: HttpEvent):
    r = await get_redis()
    await r.xadd("http", {"user": ev.user, "dest": ev.dest, "bytes": str(ev.bytes)})
    return {"status":"ok"}

@app.post("/ingest/netflow")
async def ingest_netflow(ev: NetflowEvent):
    r = await get_redis()
    await r.xadd("netflow", {"src_host": ev.src_host, "dst_host": ev.dst_host, "proto": ev.proto})
    return {"status":"ok"}
