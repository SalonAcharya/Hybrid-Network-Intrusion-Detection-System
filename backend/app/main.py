from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .database import Base, engine, get_db
from .schemas import AlertIn, AlertOut, AlertsList, StatsOut
from . import crud

app = FastAPI(title="Hybrid NIDS Backend", version="2.0.0")

Base.metadata.create_all(bind=engine)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:5174", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/events", response_model=AlertOut)
def ingest_event(payload: AlertIn, db: Session = Depends(get_db)):
    if payload.ml_label.strip() == "":
        raise HTTPException(status_code=400, detail="ml_label cannot be empty")
    return crud.create_alert(db, payload)

@app.get("/alerts/recent", response_model=list[AlertOut])
def get_recent_alerts(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Live feed: returns the most recent N alerts. Used for real-time panel."""
    return crud.get_recent_alerts(db, limit=limit)

@app.get("/alerts", response_model=AlertsList)
def get_alerts(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: str | None = Query(None, pattern="^(low|medium|high)$"),
    ml_label: str | None = None,
    detection_type: str | None = Query(None, pattern="^(suricata|ml|hybrid)$"),  # NEW
    search: str | None = None,
    db: Session = Depends(get_db),
):
    total, items = crud.list_alerts(
        db,
        limit=limit,
        offset=offset,
        severity=severity,
        ml_label=ml_label,
        detection_type=detection_type,
        search=search,
    )
    return {"total": total, "items": items}

@app.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert_by_id(alert_id: int, db: Session = Depends(get_db)):
    row = crud.get_alert(db, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return row

@app.get("/stats", response_model=StatsOut)
def stats(
    window_minutes: int = Query(60, ge=1, le=1440),
    db: Session = Depends(get_db)
):
    return crud.get_stats(db, window_minutes=window_minutes)