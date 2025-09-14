from __future__ import annotations
import logging
from typing import Any, Dict
from elasticsearch import AsyncElasticsearch, TransportError
from tenacity import retry, wait_exponential_jitter, stop_after_attempt, retry_if_exception_type
from .circuit_breaker import CircuitBreaker
from .config import settings

logger = logging.getLogger(__name__)

class ESClient:
    def __init__(self) -> None:
        self.client = AsyncElasticsearch(
            settings.ES_URL,
            basic_auth=(settings.ES_USERNAME, settings.ES_PASSWORD) if settings.ES_USERNAME else None,
            request_timeout=30,
            max_retries=5,
            retry_on_timeout=True,
        )
        self.cb = CircuitBreaker(failure_threshold=5, recovery_time=20.0)

    async def close(self) -> None:
        await self.client.close()

    async def ensure_ilm(self) -> None:
        policy = {
            "policy": {
                "phases": {
                    "hot": {"actions": {"rollover": {"max_size": "5gb", "max_age": "7d"}}},
                    "warm": {"min_age": "7d", "actions": {"forcemerge": {"max_num_segments": 1}}},
                    "delete": {"min_age": "30d", "actions": {"delete": {}}},
                }
            }
        }
        await self.client.ilm.put_lifecycle(policy=settings.ES_ILM_POLICY, body=policy)
        index_template = {
            "index_patterns": [settings.ES_INDEX_INCIDENTS+"-*"],
            "data_stream": {},
            "template": {"settings": {"index.lifecycle.name": settings.ES_ILM_POLICY}},
        }
        await self.client.indices.put_index_template(name="tdr-incidents-template", body=index_template, create=True, ignore=409)

    @retry(wait=wait_exponential_jitter(1, 5), stop=stop_after_attempt(4), reraise=True,
           retry=retry_if_exception_type((TransportError,)))
    async def index_doc(self, index: str, doc: Dict[str, Any]) -> Dict[str, Any]:
        if self.cb.is_open:
            raise RuntimeError("ES circuit open")
        return await self.client.index(index=index, document=doc, op_type="create", refresh=False)

    async def health(self) -> bool:
        try:
            await self.client.cluster.health()
            return True
        except Exception:
            return False
