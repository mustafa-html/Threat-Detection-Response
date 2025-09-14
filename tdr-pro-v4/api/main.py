from __future__ import annotations
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .blue_team_app import app as orchestrator_app
from .ml_app import app as model_app

root = FastAPI(title="TDR Pro API", version="1.0.0")
root.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
root.mount("/orchestrator", orchestrator_app)
root.mount("/ml", model_app)
