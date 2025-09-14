# TDR Pro (v4 — Addresses Realism Gaps)
**High-impact fixes:** real IP blocking (Redis blocklist + optional iptables), ingestion pipeline → Redis Streams, MITRE mapping from YAML, user management (register/login/refresh), principal auditing.

## Run (dev)
```bash
export JWT_SECRETS="dev-super-secret-please-change"
export DEV_ADMIN_EMAIL="admin@example.com"
export DEV_ADMIN_PASSWORD="Passw0rd!"
uvicorn blue_team.responder.incident_orchestrator:app --reload --port 8000
uvicorn data_pipeline.ingest_service:app --reload --port 8002
uvicorn ml.anomaly_detection.model_server:app --reload --port 8001
uvicorn api.main:root --reload --port 8080
pytest -q
```
- **Blocklist** stored in Redis (`blocklist:<ip>`). Set `ENABLE_IPTABLES=true` to also apply `iptables` (requires privileges).
- **Ingestion**: POST to `/ingest/auth`, `/ingest/http`, `/ingest/netflow` to feed the correlation engine.
- **Register/Login**: `/auth/register` (admin token required), `/auth/login` issues access+refresh.
- **Indicators limits**: max keys/bytes enforced.

This version converts “security theater” into **real actions** and fills the data pipeline gap.
