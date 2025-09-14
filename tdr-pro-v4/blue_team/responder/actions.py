from __future__ import annotations
import logging, time, subprocess
from typing import Dict, Any
import httpx
from redis.asyncio import Redis
from ipaddress import ip_address
from common.config import settings

logger = logging.getLogger(__name__)

def assert_public_ip(ip: str) -> None:
    # Reject invalid/private/reserved IPs unless ALLOW_INTERNAL_IP_BLOCKS is True.
    try:
        ip_obj = ip_address(ip)
    except ValueError:
        raise ValueError("Invalid IP address")
    if settings.ALLOW_INTERNAL_IP_BLOCKS:
        return
    if ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        raise ValueError("Blocking internal or special IPs is disabled by policy")

class RateLimiter:
    def __init__(self, redis: Redis, prefix: str = "rl", max_per_minute: int = 60) -> None:
        self.redis = redis
        self.prefix = prefix
        self.max_per_minute = max_per_minute

    async def allow(self, key: str) -> bool:
        now = int(time.time() // 60)
        rkey = f"{self.prefix}:{key}:{now}"
        val = await self.redis.incr(rkey)
        if val == 1:
            await self.redis.expire(rkey, 70)
        return val <= self.max_per_minute

async def abuseipdb_reputation(ip: str) -> Dict[str, Any]:
    key = settings.ABUSEIPDB_KEY
    if not key:
        return {"ip": ip, "abuse_confidence_score": None, "source": "none"}
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": "90"},
                            headers={"Key": key, "Accept": "application/json"})
            r.raise_for_status()
            data = r.json().get("data", {})
            return {"ip": ip, "abuse_confidence_score": data.get("abuseConfidenceScore"), "source": "abuseipdb"}
    except Exception as e:
        logger.warning("AbuseIPDB failed: %s", e)
        return {"ip": ip, "abuse_confidence_score": None, "source": "fallback"}

async def block_ip_effective(redis: Redis, ip: str, ttl: int) -> str:
    await redis.setex(f"blocklist:{ip}", ttl, "1")
    if settings.ENABLE_IPTABLES:
        try:
            subprocess.run(["iptables","-I","INPUT","-s",ip,"-j","DROP"], check=True)
        except Exception as e:
            logger.warning("iptables failed: %s", e)
    return f"blocked:{ip}:{ttl}"

async def unblock_ip_effective(redis: Redis, ip: str) -> str:
    await redis.delete(f"blocklist:{ip}")
    if settings.ENABLE_IPTABLES:
        try:
            subprocess.run(["iptables","-D","INPUT","-s",ip,"-j","DROP"], check=True)
        except Exception as e:
            logger.warning("iptables remove failed: %s", e)
    return f"unblocked:{ip}"
