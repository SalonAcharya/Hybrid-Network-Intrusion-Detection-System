from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .database import Base, engine, get_db
from .schemas import AlertIn, AlertOut, AlertsList, StatsOut
from . import crud

app = FastAPI(title="Hybrid NIDS Backend", version="1.0.0")

Base.metadata.create_all(bind=engine)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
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

@app.get("/alerts", response_model=AlertsList)
def get_alerts(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: str | None = Query(None, pattern="^(low|medium|high)$"),
    ml_label: str | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
):
    total, items = crud.list_alerts(
        db,
        limit=limit,
        offset=offset,
        severity=severity,
        ml_label=ml_label,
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