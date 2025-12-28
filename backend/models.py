from pydantic import BaseModel
from typing import List, Optional, Any

class LogEntry(BaseModel):
    timestamp: str
    user: Optional[str] = None
    ip: str
    status: Any
    url: Optional[str] = None

class Alert(BaseModel):
    alert_type: str
    user: Optional[str] = None
    ip: str
    severity: str

class Incident(BaseModel):
    incident_id: str
    incident_type: str
    severity: str
    confidence: float
    ioc: List[str]
    timeline: List[dict]
    recommendations: List[str]
    ai_summary: Optional[str] = None

class LoginRequest(BaseModel):
    user: str
    ip: str
    password: str

class ReconRequest(BaseModel):
    ip: str
    attack_type: str
