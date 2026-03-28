from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import select, func, desc
from .models import Alert
from .schemas import AlertIn

def create_alert(db: Session, a: AlertIn) -> Alert:
    row = Alert(
        timestamp=a.timestamp,
        severity=a.severity,
        src_ip=a.src_ip,
        src_port=a.src_port,
        dest_ip=a.dest_ip,
        dest_port=a.dest_port,
        proto=a.proto,
        signature=a.signature,
        category=a.category,
        suricata_gid=a.suricata_gid,
        suricata_sid=a.suricata_sid,
        ml_label=a.ml_label,
        confidence=a.confidence,
        detection_type=a.detection_type,
        raw_json=a.raw_json,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row

def get_alert(db: Session, alert_id: int):
    return db.get(Alert, alert_id)

def list_alerts(
    db: Session,
    limit: int = 100,
    offset: int = 0,
    severity: str | None = None,
    ml_label: str | None = None,
    detection_type: str | None = None,
    search: str | None = None,
):
    stmt = select(Alert)

    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if ml_label:
        stmt = stmt.where(Alert.ml_label == ml_label)
    if detection_type:
        stmt = stmt.where(Alert.detection_type == detection_type)
    if search:
        like = f"%{search}%"
        stmt = stmt.where(
            (Alert.src_ip.like(like)) |
            (Alert.dest_ip.like(like)) |
            (Alert.signature.like(like))
        )

    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(
        stmt.order_by(Alert.timestamp.desc()).limit(limit).offset(offset)
    ).all()

    return total, items

def get_recent_alerts(db: Session, limit: int = 20):
    items = db.scalars(
        select(Alert).order_by(Alert.timestamp.desc()).limit(limit)
    ).all()
    return items

def get_stats(db: Session, window_minutes: int = 60):
    # Use created_at (when the record was inserted into DB) instead of
    # timestamp (the original Suricata event time which may be old).
    # This ensures stats always reflect what's actually in the DB.
    since = datetime.utcnow() - timedelta(minutes=window_minutes)

    # For total counts — use ALL records, not time-filtered
    total_events = db.scalar(
        select(func.count()).select_from(Alert)
    ) or 0

    sev_rows = db.execute(
        select(Alert.severity, func.count())
        .group_by(Alert.severity)
    ).all()
    severity_counts = {k: int(v) for k, v in sev_rows}

    ml_rows = db.execute(
        select(Alert.ml_label, func.count())
        .group_by(Alert.ml_label)
    ).all()
    ml_counts = {k: int(v) for k, v in ml_rows}

    dt_rows = db.execute(
        select(Alert.detection_type, func.count())
        .group_by(Alert.detection_type)
    ).all()
    detection_type_counts = {k: int(v) for k, v in dt_rows}

    top_src = db.execute(
        select(Alert.src_ip, func.count().label("c"))
        .group_by(Alert.src_ip)
        .order_by(desc("c"))
        .limit(5)
    ).all()
    top_src_ips = [{"src_ip": ip, "count": int(c)} for ip, c in top_src]

    # Timeline: use created_at so recent inserts show on timeline
    per_min_rows = db.execute(
        select(
            func.strftime("%Y-%m-%d %H:%M", Alert.created_at).label("minute"),
            func.count().label("count")
        )
        .where(Alert.created_at >= since)
        .group_by("minute")
        .order_by("minute")
    ).all()
    alerts_per_minute = [{"minute": m, "count": int(c)} for m, c in per_min_rows]

    return {
        "window_minutes": window_minutes,
        "total_events": int(total_events),
        "severity_counts": severity_counts,
        "ml_counts": ml_counts,
        "detection_type_counts": detection_type_counts,
        "top_src_ips": top_src_ips,
        "alerts_per_minute": alerts_per_minute,
    }