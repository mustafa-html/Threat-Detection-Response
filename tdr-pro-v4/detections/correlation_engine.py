from __future__ import annotations
import asyncio, logging, time, statistics, jwt, yaml
from typing import Dict, Any
from redis.asyncio import Redis
import httpx
from common.config import settings

logger = logging.getLogger(__name__)

def load_mitre() -> Dict[str,Dict[str,str]]:
    try:
        with open("detections/mitre_mappings.yaml","r",encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}

MITRE = load_mitre()

def make_service_token(sub: str = "correlator", role: str = "analyst") -> str:
    secret = settings.JWT_SECRETS.split(",")[0].strip()
    payload = {"sub": sub, "role": role, "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "exp": int(time.time())+300}
    return jwt.encode(payload, secret, algorithm="HS256")

class CorrelationEngine:
    def __init__(self, redis: Redis, orchestrator_url: str = "http://localhost:8000"):
        self.r = redis
        self.orch = orchestrator_url
        self.http = httpx.AsyncClient(timeout=5)
        self.token = make_service_token()

    async def start(self) -> None:
        for s in ("auth","http","netflow"):
            try:
                await self.r.xgroup_create(name=s, groupname="cg", id="$", mkstream=True)
            except Exception:
                pass
        while True:
            await self.process_once()
            await asyncio.sleep(0.1)

    async def process_once(self) -> None:
        streams = await self.r.xreadgroup(groupname="cg", consumername="worker1",
                                          streams={"auth": ">", "http": ">", "netflow": ">"},
                                          count=100, block=100)
        for stream, msgs in streams:
            for msg_id, data in msgs:
                d = {k.decode(): v.decode() for k,v in data.items()}
                if stream == b"auth":
                    await self.handle_auth(d)
                elif stream == b"http":
                    await self.handle_http(d)
                elif stream == b"netflow":
                    await self.handle_netflow(d)
                await self.r.xack(stream, "cg", msg_id)

    async def handle_auth(self, d: Dict[str,str]) -> None:
        ip = d.get("src_ip","")
        user = d.get("user","")
        ok = d.get("ok","0") == "1"
        now = int(time.time() // 60)
        key = f"bf:{user}:{now}"
        val = await self.r.incrby(key, 0 if ok else 1)
        if val == 1:
            await self.r.expire(key, 120)
        # adaptive threshold based on moving average of failures across users
        global_key = f"bf:global:{now}"
        g = await self.r.incrby(global_key, 0 if ok else 1)
        if g == 1: await self.r.expire(global_key, 120)
        threshold = max(5, int(g/50) + 5)  # basic adaptation
        if val >= threshold and not ok:
            meta = MITRE.get("credential_stuffing", {})
            await self.raise_incident("Credential stuffing", f"{user} failures={val} thr={threshold}", {"user":user,"count":val,"src_ip":ip, **meta})

    async def handle_http(self, d: Dict[str,str]) -> None:
        user = d.get("user","")
        dest = d.get("dest","")
        size = int(d.get("bytes","0"))
        key = f"exfil:{user}:sizes"
        await self.r.lpush(key, size)
        await self.r.ltrim(key, 0, 199)
        sizes = [int(x) for x in await self.r.lrange(key, 0, -1)]
        if len(sizes) >= 30:
            mu = statistics.mean(sizes)
            sd = statistics.pstdev(sizes) or 1
            if size > mu + 6*sd:
                meta = MITRE.get("data_exfil", {})
                await self.raise_incident("Data exfiltration", f"Large POST to {dest}", {"user":user,"bytes":size,"mean":mu,"stdev":sd,"dest":dest, **meta})

    async def handle_netflow(self, d: Dict[str,str]) -> None:
        src = d.get("src_host","")
        dst = d.get("dst_host","")
        proto = d.get("proto","")
        if proto in ("smb","rdp","winrm","ssh"):
            peer_key = f"lm:peers:{src}"
            await self.r.sadd(peer_key, dst)
            await self.r.expire(peer_key, 900)
            peer_count = await self.r.scard(peer_key)
            dynamic_thr = 10
            if peer_count >= dynamic_thr:
                meta = MITRE.get("lateral_movement", {})
                await self.raise_incident("Lateral movement", f"{src} lateral to {peer_count} hosts", {"src":src,"peers":peer_count, **meta})

    async def raise_incident(self, title: str, desc: str, indicators: Dict[str,Any]) -> None:
        payload = {"title":title,"description":desc,"source":"correlation_engine","severity":"high","indicators":indicators}
        try:
            r = await self.http.post(f"{self.orch}/incidents", json=payload, headers={"Authorization": f"Bearer {self.token}"})
            r.raise_for_status()
        except Exception as e:
            logger.error("raise_incident failed: %s", e)
