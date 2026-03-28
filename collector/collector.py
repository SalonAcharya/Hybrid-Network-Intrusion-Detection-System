import json
import time
import os
from pathlib import Path
from datetime import datetime

import joblib
import numpy as np
import requests

BASE_DIR = Path(__file__).resolve().parent.parent

EVE_FILE = Path("/var/log/suricata/eve.json")
API_URL = "http://127.0.0.1:8000/events"

MODEL_PATH = BASE_DIR / "ml-model" / "model_logreg.joblib"
SCALER_PATH = BASE_DIR / "ml-model" / "scaler.joblib"

model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)

POLL_INTERVAL = 2


def parse_ts(ts: str):
    if not ts:
        return None
    ts = ts.replace("T", " ").replace("+0000", "")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def extract_features(event):
    flow = event.get("flow", {})
    dest_port = float(event.get("dest_port", 0))
    pkts_to_server = float(flow.get("pkts_toserver", 0))
    pkts_to_client = float(flow.get("pkts_toclient", 0))
    bytes_to_server = float(flow.get("bytes_toserver", 0))
    bytes_to_client = float(flow.get("bytes_toclient", 0))

    duration = 1.0
    start_dt = parse_ts(flow.get("start"))
    end_dt = parse_ts(flow.get("end"))
    if start_dt and end_dt:
        duration = max((end_dt - start_dt).total_seconds(), 0.000001)

    flow_bytes_per_s = (bytes_to_server + bytes_to_client) / duration
    flow_pkts_per_s = (pkts_to_server + pkts_to_client) / duration

    features = np.array([[
        dest_port,
        duration,
        pkts_to_server,
        pkts_to_client,
        bytes_to_server,
        bytes_to_client,
        flow_bytes_per_s,
        flow_pkts_per_s,
    ]], dtype=float)

    return scaler.transform(features)


def send_to_backend(event, ml_label, confidence, detection_type):
    """Send alert to backend with detection_type field."""
    alert_data = event.get("alert", {})

    severity_map = {1: "high", 2: "medium", 3: "low"}

    # Severity: use Suricata severity if available, else derive from ML
    if alert_data:
        severity = severity_map.get(alert_data.get("severity", 2), "medium")
    else:
        severity = "high" if ml_label == "attack" else "low"

    payload = {
        "timestamp": event.get("timestamp"),
        "severity": severity,
        "src_ip": event.get("src_ip", "0.0.0.0"),
        "src_port": event.get("src_port", 0),
        "dest_ip": event.get("dest_ip", "0.0.0.0"),
        "dest_port": event.get("dest_port", 0),
        "proto": event.get("proto", "TCP"),
        "signature": alert_data.get("signature", "ML Anomaly Detected") if alert_data else "ML Anomaly Detected",
        "category": alert_data.get("category", "Anomaly") if alert_data else "Anomaly",
        "suricata_gid": alert_data.get("gid", None),
        "suricata_sid": alert_data.get("signature_id", None),
        "ml_label": ml_label,
        "confidence": confidence,
        "detection_type": detection_type,  # "suricata", "ml", or "hybrid"
        "raw_json": json.dumps(event),
    }

    try:
        response = requests.post(API_URL, json=payload, timeout=5)
        if response.status_code == 200:
            icon = "🔴" if ml_label == "attack" else "🟢"
            print(f"{icon} [{detection_type.upper()}] {ml_label} ({confidence:.2f}) | {payload['src_ip']} -> {payload['dest_ip']} | {payload['signature'][:55]}")
        else:
            print(f"[ERROR] Backend {response.status_code}: {response.text}")
    except Exception as e:
        print(f"[ERROR] Failed to send: {e}")


def process_event(event):
    """Process a single eve.json event and send to backend."""
    event_type = event.get("event_type", "")

    # ── SURICATA ALERT EVENT ─────────────────────────────────
    if event_type == "alert":
        alert_data = event.get("alert", {})

        # Suricata fired = confirmed attack, tag as hybrid
        ml_label = "attack"
        confidence = 0.90
        detection_type = "hybrid"

        if "flow" in event:
            try:
                features = extract_features(event)
                prob = float(model.predict_proba(features).max())
                confidence = max(prob, 0.75)
            except Exception:
                confidence = 0.90

        send_to_backend(event, ml_label, confidence, detection_type)

    # ── FLOW EVENT: ML-only detection ───────────────────────
    elif event_type == "flow":
        if "flow" not in event:
            return
        try:
            features = extract_features(event)
            pred = model.predict(features)[0]
            prob = float(model.predict_proba(features).max())
            ml_label = "attack" if pred == 1 else "normal"
            confidence = prob

            # Only send ML-detected attacks to reduce noise
            if ml_label == "attack":
                send_to_backend(event, ml_label, confidence, "ml")
        except Exception as e:
            pass  # silently skip bad flow events


def run_batch():
    """Process entire existing eve.json — use for testing with existing data."""
    if not EVE_FILE.exists():
        print(f"[ERROR] eve.json not found: {EVE_FILE}")
        return

    print(f"[INFO] Batch mode: {EVE_FILE}")
    sent = 0
    event_types = {}

    with open(EVE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                et = event.get("event_type", "?")
                event_types[et] = event_types.get(et, 0) + 1
                process_event(event)
                sent += 1
            except json.JSONDecodeError:
                continue

    print(f"\n[DONE] Processed {sent} events.")
    print(f"[INFO] Event types: {event_types}")


def run_continuous():
    """
    Tail eve.json continuously — processes only NEW lines in real-time.
    This is the main mode for live monitoring.
    """
    if not EVE_FILE.exists():
        print(f"[ERROR] eve.json not found: {EVE_FILE}")
        return

    print(f"[INFO] Continuous mode — watching: {EVE_FILE}")
    print(f"[INFO] Polling every {POLL_INTERVAL}s for new events")
    print(f"[INFO] API: {API_URL}")
    print("-" * 60)

    # Seek to end — only process NEW events from now on
    with open(EVE_FILE, "r", encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)
        current_pos = f.tell()

    print(f"[INFO] Skipped existing lines. Watching for new events...\n")

    while True:
        try:
            with open(EVE_FILE, "r", encoding="utf-8") as f:
                f.seek(current_pos)
                new_lines = f.readlines()
                current_pos = f.tell()

            for line in new_lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    process_event(event)
                except json.JSONDecodeError:
                    continue

        except Exception as e:
            print(f"[ERROR] File read error: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    import sys
    if "--batch" in sys.argv:
        run_batch()
    else:
        run_continuous()