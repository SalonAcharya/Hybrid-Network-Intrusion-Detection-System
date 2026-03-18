import json
from pathlib import Path
from datetime import datetime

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


def parse_ts(ts: str):
    if not ts:
        return None

    ts = ts.replace("T", " ").replace("+0000", "")
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        try:
            return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


def extract_features(event):
    """
    Build the 8 features expected by the trained scaler/model.

    Expected training features:
    1. Destination Port
    2. Flow Duration
    3. Total Fwd Packets
    4. Total Backward Packets
    5. Total Length of Fwd Packets
    6. Total Length of Bwd Packets
    7. Flow Bytes/s
    8. Flow Packets/s
    """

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

    flow_bytes_per_s = (bytes_to_server + bytes_to_client) / duration if duration > 0 else 0.0
    flow_pkts_per_s = (pkts_to_server + pkts_to_client) / duration if duration > 0 else 0.0

    features = np.array([[
        dest_port,         # Destination Port
        duration,          # Flow Duration
        pkts_to_server,    # Total Fwd Packets
        pkts_to_client,    # Total Backward Packets
        bytes_to_server,   # Total Length of Fwd Packets
        bytes_to_client,   # Total Length of Bwd Packets
        flow_bytes_per_s,  # Flow Bytes/s
        flow_pkts_per_s    # Flow Packets/s
    ]], dtype=float)

    return scaler.transform(features)


def send_to_backend(event, ml_label, confidence):
    alert_data = event.get("alert", {})

    severity_map = {
        1: "high",
        2: "medium",
        3: "low"
    }

    payload = {
        "timestamp": event.get("timestamp"),
        "severity": severity_map.get(alert_data.get("severity", 2), "medium"),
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

            if event_type != "alert":
                continue

            alert_events += 1

            if "flow" not in event:
                print("[WARN] Alert event has no flow data, skipping")
                continue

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