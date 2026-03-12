import json
from pathlib import Path

import joblib
import numpy as np
import requests

# Base project path: Hybrid-NIDS-FYP/
BASE_DIR = Path(__file__).resolve().parent.parent

EVE_FILE = BASE_DIR / "suricata" / "eve.json"
API_URL = "http://127.0.0.1:8000/events"

MODEL_PATH = BASE_DIR / "ml-model" / "model_logreg.joblib"
SCALER_PATH = BASE_DIR / "ml-model" / "scaler.joblib"

# Load ML model and scaler
model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)


def extract_features(event):
    """
    Temporary minimal feature extraction.
    For now, only protocol is converted to a numeric feature.
    Later we should replace this with real feature mapping
    using feature_list.json / live_detect.py.
    """
    proto = event.get("proto", "TCP")

    proto_map = {
        "TCP": 1,
        "UDP": 2,
        "ICMP": 3
    }

    proto_num = proto_map.get(proto, 0)

    features = np.array([[proto_num]], dtype=float)
    return scaler.transform(features)


def send_to_backend(event, ml_label, confidence):
    alert_data = event.get("alert", {})

    payload = {
        "timestamp": event.get("timestamp"),
        "severity": "medium",
        "src_ip": event.get("src_ip", "0.0.0.0"),
        "src_port": event.get("src_port", 0),
        "dest_ip": event.get("dest_ip", "0.0.0.0"),
        "dest_port": event.get("dest_port", 0),
        "proto": event.get("proto", "TCP"),
        "signature": alert_data.get("signature", "Unknown"),
        "category": alert_data.get("category", "Unknown"),
        "suricata_gid": alert_data.get("gid", 1),
        "suricata_sid": alert_data.get("signature_id", 1),
        "ml_label": ml_label,
        "confidence": confidence,
        "raw_json": json.dumps(event)
    }

    try:
        response = requests.post(API_URL, json=payload, timeout=5)
        if response.status_code == 200:
            print(f"[OK] Sent alert: {ml_label} | {payload['src_ip']} -> {payload['dest_ip']}")
        else:
            print(f"[ERROR] Backend returned {response.status_code}: {response.text}")
    except Exception as e:
        print(f"[ERROR] Failed to send event: {e}")


def run():
    if not EVE_FILE.exists():
        print(f"[ERROR] eve.json not found: {EVE_FILE}")
        return

    print(f"[INFO] Reading events from: {EVE_FILE}")
    print(f"[INFO] Using model: {MODEL_PATH}")
    print(f"[INFO] Using scaler: {SCALER_PATH}")

    total_lines = 0
    valid_json_lines = 0
    alert_events = 0
    sent_events = 0
    other_event_types = {}

    with open(EVE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            total_lines += 1
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)
                valid_json_lines += 1
            except json.JSONDecodeError:
                print("[WARN] Skipping invalid JSON line")
                continue

            event_type = event.get("event_type", "missing")
            other_event_types[event_type] = other_event_types.get(event_type, 0) + 1

            # Only process Suricata alert events
            if event_type != "alert":
                continue

            alert_events += 1

            try:
                features = extract_features(event)
                pred = model.predict(features)[0]
                prob = float(model.predict_proba(features).max())

                label = "attack" if pred == 1 else "normal"

                print(f"[INFO] Prediction: {label} ({prob:.4f})")
                send_to_backend(event, label, prob)
                sent_events += 1

            except Exception as e:
                print(f"[ERROR] Failed to process alert event: {e}")

    print("\n[SUMMARY]")
    print(f"Total lines read: {total_lines}")
    print(f"Valid JSON lines: {valid_json_lines}")
    print(f"Alert events found: {alert_events}")
    print(f"Alert events sent: {sent_events}")
    print(f"Event types seen: {other_event_types}")

    if alert_events == 0:
        print("\n[INFO] No alert events were found in eve.json.")
        print("[INFO] That is why /alerts is still 0.")
        print("[INFO] You need a Suricata eve.json file that contains event_type='alert' entries.")


if __name__ == "__main__":
    run()