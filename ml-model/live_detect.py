import json
import time
import csv
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd

# ---- Paths ----
EVE = Path("/var/log/suricata/eve.json")
MODEL_PATH = "model_logreg.joblib"
SCALER_PATH = "scaler.joblib"
OUT_CSV = "live_predictions.csv"

# ---- Feature schema (MUST match training) ----
FEATURE_COLS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]


def parse_ts(ts: str) -> datetime:
    # Example: 2026-01-28T16:46:52.429681+0000
    ts = ts.replace("Z", "+0000")
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")


def follow_json_lines(path: Path):
    """
    Follow a growing JSONL file like `tail -f`.
    Start at EOF so only new events are processed.
    """
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def flow_event_to_vector(ev: dict):
    """
    Convert Suricata flow event → CIC-IDS2017-compatible feature vector
    """
    if ev.get("event_type") != "flow":
        return None

    flow = ev.get("flow", {})
    start = flow.get("start")
    end = flow.get("end")

    if not start or not end:
        return None

    try:
        dur_s = (parse_ts(end) - parse_ts(start)).total_seconds()
    except Exception:
        return None

    dur_s = max(dur_s, 1e-6)  # avoid divide-by-zero

    pkts_fwd = float(flow.get("pkts_toserver", 0))
    pkts_bwd = float(flow.get("pkts_toclient", 0))
    bytes_fwd = float(flow.get("bytes_toserver", 0))
    bytes_bwd = float(flow.get("bytes_toclient", 0))

    bytes_total = bytes_fwd + bytes_bwd
    pkts_total = pkts_fwd + pkts_bwd

    flow_duration_us = dur_s * 1_000_000.0  # CIC uses microseconds

    vec = [
        float(ev.get("dest_port", 0)),
        flow_duration_us,
        pkts_fwd,
        pkts_bwd,
        bytes_fwd,
        bytes_bwd,
        bytes_total / dur_s,
        pkts_total / dur_s,
    ]

    return vec, dur_s


def ensure_csv_header(path: str):
    out = Path(path)
    if out.exists():
        return
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "timestamp",
            "src_ip", "src_port",
            "dest_ip", "dest_port",
            "proto",
            "duration_s",
            "prediction",
            "p_attack",
            *FEATURE_COLS
        ])


def append_csv_row(path: str, row: list):
    with open(path, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(row)


def main():
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    ensure_csv_header(OUT_CSV)

    print("Loaded model + scaler.")
    print(f"Following: {EVE}")
    print("Tip: generate traffic in another terminal (curl / wget / browser).")
    print("Printing + logging predictions...\n")

    shown = 0

    for ev in follow_json_lines(EVE):
        out = flow_event_to_vector(ev)
        if out is None:
            continue

        vec, dur_s = out

        # ---- FIX: use DataFrame so feature names match scaler ----
        X_df = pd.DataFrame([vec], columns=FEATURE_COLS)
        X = scaler.transform(X_df)

        pred = int(model.predict(X)[0])
        proba = float(model.predict_proba(X)[0][1])

        label = "ATTACK" if pred == 1 else "BENIGN"

        ts = ev.get("timestamp")
        src_ip = ev.get("src_ip")
        src_port = ev.get("src_port")
        dest_ip = ev.get("dest_ip")
        dest_port = ev.get("dest_port")
        proto = ev.get("proto")

        print(
            f"{ts} {label} p_attack={proba:.3f} "
            f"{src_ip}:{src_port} -> {dest_ip}:{dest_port} "
            f"proto={proto} dur={dur_s:.6f}s"
        )

        append_csv_row(OUT_CSV, [
            ts,
            src_ip, src_port,
            dest_ip, dest_port,
            proto,
            f"{dur_s:.6f}",
            label,
            f"{proba:.6f}",
            *[f"{v:.6f}" for v in vec]
        ])

        shown += 1
        if shown >= 50:
            print("\nLogged 50 predictions. Stopping.")
            break


if __name__ == "__main__":
    main()
