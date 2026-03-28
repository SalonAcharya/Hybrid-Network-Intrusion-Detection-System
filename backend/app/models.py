from sqlalchemy import Column, Integer, String, DateTime, Float, Text, Index
from sqlalchemy.sql import func
from .database import Base

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)

    timestamp = Column(DateTime, nullable=False, index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)

    severity = Column(String(10), nullable=False, index=True)

    src_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=True)

    dest_ip = Column(String(64), nullable=False, index=True)
    dest_port = Column(Integer, nullable=True)

    proto = Column(String(16), nullable=True, index=True)

    signature = Column(String(512), nullable=True, index=True)
    category = Column(String(256), nullable=True)

    suricata_gid = Column(Integer, nullable=True)
    suricata_sid = Column(Integer, nullable=True)

    ml_label = Column(String(64), nullable=False, index=True)
    confidence = Column(Float, nullable=True)

    # NEW: "suricata" = detected by Suricata signature
    #      "ml"       = detected by ML model only
    #      "hybrid"   = both Suricata alert + ML confirmed attack
    detection_type = Column(String(16), nullable=False, default="ml", index=True)

    raw_json = Column(Text, nullable=True)

Index("idx_alerts_src_dest_time", Alert.src_ip, Alert.dest_ip, Alert.timestamp)