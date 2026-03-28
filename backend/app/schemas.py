from datetime import datetime
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class AlertIn(BaseModel):
    timestamp: datetime
    severity: str = Field(..., pattern="^(low|medium|high)$")

    src_ip: str
    src_port: Optional[int] = None

    dest_ip: str
    dest_port: Optional[int] = None

    proto: Optional[str] = None

    signature: Optional[str] = None
    category: Optional[str] = None

    suricata_gid: Optional[int] = None
    suricata_sid: Optional[int] = None

    ml_label: str
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    # NEW: who detected this event
    detection_type: str = Field(default="ml", pattern="^(suricata|ml|hybrid)$")

    raw_json: Optional[str] = None


class AlertOut(BaseModel):
    id: int
    timestamp: datetime
    created_at: datetime

    severity: str
    src_ip: str
    src_port: Optional[int]

    dest_ip: str
    dest_port: Optional[int]

    proto: Optional[str]
    signature: Optional[str]
    category: Optional[str]

    suricata_gid: Optional[int]
    suricata_sid: Optional[int]

    ml_label: str
    confidence: Optional[float]
    detection_type: str  # NEW
    raw_json: Optional[str]

    class Config:
        from_attributes = True


class AlertsList(BaseModel):
    total: int
    items: List[AlertOut]


class StatsOut(BaseModel):
    window_minutes: int
    total_events: int
    severity_counts: Dict[str, int]
    ml_counts: Dict[str, int]
    detection_type_counts: Dict[str, int]  # NEW
    top_src_ips: List[Dict[str, Any]]
    alerts_per_minute: List[Dict[str, Any]]