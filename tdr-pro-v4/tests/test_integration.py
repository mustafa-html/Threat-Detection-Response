import os, time, jwt, pytest
os.environ["JWT_SECRETS"] = "test-secret"
from common.config import settings

def make_token(role="admin", sub="tester"):
    payload = {"sub": sub, "role": role, "iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "exp": int(time.time())+600}
    return jwt.encode(payload, "test-secret", algorithm="HS256")

from httpx import AsyncClient
from blue_team.responder.incident_orchestrator import app as orch_app
from ml.anomaly_detection.model_server import app as ml_app
from data_pipeline.ingest_service import app as ingest_app

@pytest.mark.asyncio
async def test_incident_lifecycle_secure_and_blocklist():
    token = make_token("admin")
    headers = {"Authorization": f"Bearer {token}"}
    async with AsyncClient(app=orch_app, base_url="http://test") as ac:
        payload = {"title":"Test Incident","description":"Detected by test <script>bad()</script>","source":"test","severity":"high","indicators":{"src_ip":"203.0.113.10"}}
        r = await ac.post("/incidents", json=payload, headers=headers); assert r.status_code == 200
        inc = r.json()
        assert "<" not in inc["description"]
        r = await ac.post(f"/incidents/{inc['id']}/transition/triaged", headers=headers); assert r.status_code == 200
        r = await ac.post(f"/incidents/{inc['id']}/contain/block_ip/203.0.113.10", headers=headers); assert r.status_code == 200
        r = await ac.post(f"/incidents/{inc['id']}/rollback/block_ip/203.0.113.10", headers=headers); assert r.status_code == 200
        r = await ac.post(f"/incidents/{inc['id']}/contain/block_ip/10.0.0.5", headers=headers); assert r.status_code == 400

@pytest.mark.asyncio
async def test_ingestion_endpoints():
    async with AsyncClient(app=ingest_app, base_url="http://test") as ac:
        r = await ac.post("/ingest/auth", json={"src_ip":"203.0.113.9","user":"u1","ok":False}); assert r.status_code == 200
        r = await ac.post("/ingest/http", json={"user":"u1","dest":"https://ex.com/upload","bytes":999999}); assert r.status_code == 200
        r = await ac.post("/ingest/netflow", json={"src_host":"h1","dst_host":"h2","proto":"ssh"}); assert r.status_code == 200

@pytest.mark.asyncio
async def test_model_predict():
    async with AsyncClient(app=ml_app, base_url="http://test") as ac:
        r = await ac.post("/predict", json={"failed":10,"success":0,"unique_users":1,"active_hours":20})
        assert r.status_code == 200
        data = r.json()
        assert "anomaly" in data and "score" in data and "shap" in data
