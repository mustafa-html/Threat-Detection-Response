from __future__ import annotations
from enum import Enum
from pydantic import BaseModel, Field, constr
from typing import Optional, Dict, Any
from datetime import datetime

class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

class IncidentState(str, Enum):
    detected = "detected"
    triaged = "triaged"
    contained = "contained"
    resolved = "resolved"

class Incident(BaseModel):
    id: Optional[int] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    state: IncidentState = IncidentState.detected
    severity: Severity = Severity.medium
    title: constr(strip_whitespace=True, min_length=3, max_length=140)
    description: constr(strip_whitespace=True, min_length=3, max_length=4000)
    source: constr(strip_whitespace=True, min_length=2, max_length=128)
    indicators: Dict[str, Any] = Field(default_factory=dict)
