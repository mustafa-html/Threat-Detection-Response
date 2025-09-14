from __future__ import annotations
import os, logging, joblib, numpy as np, pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from fastapi.responses import PlainTextResponse
from sklearn.ensemble import IsolationForest
import shap
from typing import List

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MODEL_PATH = os.environ.get("MODEL_PATH", "ml/anomaly_detection/model_isoforest.pkl")

REQS = Counter("model_requests_total", "Requests", ["endpoint"])
LAT = Histogram("model_latency_seconds", "Latency", ["endpoint"])
CONF = Gauge("model_confidence", "Prediction confidence")

class FeatureVector(BaseModel):
    failed: int = Field(ge=0)
    success: int = Field(ge=0)
    unique_users: int = Field(ge=1)
    active_hours: int = Field(ge=1)

class BatchRequest(BaseModel):
    items: List[FeatureVector]

app = FastAPI(title="Anomaly Model Server", version="1.0.0")

def load_or_train() -> IsolationForest:
    if os.path.exists(MODEL_PATH):
        return joblib.load(MODEL_PATH)
    df = pd.read_csv("ml/sample_auth_logs.csv")
    df["failed"] = df["failed"].astype(int)
    agg = df.groupby("src_ip").agg(failed=("failed","sum"),
                                   success=("success","sum"),
                                   unique_users=("user","nunique"),
                                   active_hours=("hour","nunique")).reset_index()
    X = agg[["failed","success","unique_users","active_hours"]].to_numpy()
    model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42).fit(X)
    joblib.dump(model, MODEL_PATH)
    return model

MODEL = load_or_train()
EXPLAINER = shap.Explainer(MODEL, np.zeros((1,4)))

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/metrics")
def metrics():
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/predict")
def predict(x: FeatureVector):
    REQS.labels("/predict").inc()
    with LAT.labels("/predict").time():
        arr = np.array([[x.failed, x.success, x.unique_users, x.active_hours]])
        score = MODEL.decision_function(arr)[0]
        pred = int(MODEL.predict(arr)[0] == -1)
        shap_vals = EXPLAINER(arr).values[0].tolist()
        CONF.set(score)
        return {"anomaly": pred, "score": float(score), "shap": shap_vals}

@app.post("/batch_predict")
def batch_predict(req: BatchRequest):
    REQS.labels("/batch_predict").inc()
    with LAT.labels("/batch_predict").time():
        X = np.array([[i.failed, i.success, i.unique_users, i.active_hours] for i in req.items])
        scores = MODEL.decision_function(X).tolist()
        preds = (MODEL.predict(X) == -1).astype(int).tolist()
        return {"anomalies": preds, "scores": scores}
