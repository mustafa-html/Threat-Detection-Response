from __future__ import annotations
import httpx, logging
from .config import settings
logger = logging.getLogger(__name__)

async def send_to_splunk(event: dict) -> None:
    if not (settings.SPLUNK_HEC_URL and settings.SPLUNK_HEC_TOKEN):
        return
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.post(settings.SPLUNK_HEC_URL, headers={"Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}"}, json={"event": event})
            r.raise_for_status()
    except Exception as e:
        logger.warning("Splunk HEC failed: %s", e)
