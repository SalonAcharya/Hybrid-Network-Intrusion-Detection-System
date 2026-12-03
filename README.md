# Hybrid Network Intrusion Detection System (NIDS)

A hybrid NIDS that combines **Suricata signature-based detection** with a **machine learning flow classifier**, and shows every alert on a live **React dashboard**. Built as my final year project for the BSc (Hons) Computer Science at the University of Wolverhampton (Herald College Kathmandu).

<!-- Add a dashboard screenshot here, e.g. save it as docs/dashboard.png and uncomment the next line -->
<!-- ![Hybrid NIDS dashboard](docs/dashboard.png) -->

## Why hybrid?

- **Signature detection (Suricata)** is precise for known attacks, but it misses anything without a matching rule.
- **ML detection** looks at flow behaviour (ports, packet counts, bytes, rates), so it can flag suspicious traffic that has no signature.

This project runs both side by side and labels every alert by where it came from.

| Detection type | Meaning |
|---|---|
| `hybrid` | Suricata fired a signature alert, and the ML model scored the same flow |
| `ml` | No signature matched, but the ML model classified the flow as an attack |
| `suricata` | Signature-only alert (supported by the backend schema) |

## Architecture

```
 Network traffic (enp0s3)
          │
          ▼
 ┌─────────────────┐   eve.json    ┌──────────────────────┐   HTTP POST   ┌──────────────────┐
 │    Suricata     │ ────────────▶ │  Collector (Python)  │ ────────────▶ │ FastAPI backend  │
 │ signature rules │  alert + flow │ feature extraction + │   /events     │  SQLite storage  │
 └─────────────────┘    events     │   ML classification  │               └────────┬─────────┘
                                   └──────────────────────┘                        │ REST API
                                                                                   ▼
                                                                         ┌──────────────────┐
                                                                         │ React dashboard  │
                                                                         │ alerts, charts,  │
                                                                         │ filters, stats   │
                                                                         └──────────────────┘
```

## How it works

1. **Capture.** Suricata watches the VM's network interface and writes `alert` and `flow` events to `/var/log/suricata/eve.json`.
2. **Collect.** `collector/collector.py` tails `eve.json` every 2 seconds and handles each new event:
   - **Alert events.** Tagged `hybrid`. Severity comes from Suricata (1 = high, 2 = medium, 3 = low), and the ML model adds a confidence score for the flow.
   - **Flow events.** The ML model classifies the flow. Only flows predicted as attacks are sent on, which keeps noise down.
3. **Classify.** Eight flow features are taken from each Suricata flow record, scaled with the saved `StandardScaler`, and passed to the trained model.
4. **Store.** The FastAPI backend validates each alert and stores it in SQLite (SQLAlchemy), with source and destination, protocol, signature, category, ML label, confidence and detection type.
5. **Visualise.** The React dashboard reads the API and shows alerts, severity and detection-type breakdowns, and charts.

## Machine learning model

| | |
|---|---|
| Dataset | CICIDS2017 (cleaned subset, ~286k flows, `dataset/cicids2017_clean.csv`) |
| Task | Binary classification: `BENIGN` vs `ATTACK` |
| Model | Logistic Regression (`class_weight="balanced"`), scikit-learn |
| Pre-processing | `StandardScaler`, stratified 80/20 train/test split |
| Features | Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, Total Length of Fwd Packets, Total Length of Bwd Packets, Flow Bytes/s, Flow Packets/s |

The features were chosen so they can be **computed live from Suricata flow records** (`pkts_toserver`, `bytes_toclient`, `start`/`end` timestamps and so on), which means the same model works on training data and on real traffic.

Training script: `ml-model/train_model.py`. It prints a confusion matrix and classification report, and saves `model_logreg.joblib`, `scaler.joblib` and `feature_list.json`.

## Lab setup and testing

All testing was done in an isolated **Ubuntu VM on VirtualBox**, with Wireshark used alongside Suricata to inspect traffic.

`attack_demo.sh` generates traffic that should trigger detections:

| Test | How | Expected detection |
|---|---|---|
| Port scan | `nmap -sS -F` against the VirtualBox gateway (10.0.2.2) | ET SCAN rules + ML |
| Attack response | Request to `testmynids.org/uid/index.html` (a public IDS test page) | GPL ATTACK_RESPONSE |
| Scanner user agents | HTTP requests with SQLmap, Nikto, masscan and zgrab user-agent strings | ET USER_AGENT / SCAN rules |
| Suspicious DNS | DNS lookups for suspicious-looking domains | ET DNS rules |
| Rapid connections | `nc -z` to common service ports (22, 23, 3306, 6379, ...) | Connection scan rules + ML |

> Only scan machines and networks you own or have permission to test.

## Tech stack

| Layer | Technologies |
|---|---|
| Detection | Suricata, eve.json logging |
| ML | Python, pandas, NumPy, scikit-learn, joblib |
| Backend | FastAPI, SQLAlchemy, SQLite, Pydantic, Uvicorn |
| Frontend | React, Vite, Recharts, Framer Motion, Lucide icons |
| Lab | Ubuntu, VirtualBox, Wireshark, Nmap, Bash |

## Project structure

```
backend/      FastAPI app (alerts API, stats, SQLite models)
collector/    Tails Suricata eve.json, extracts features, runs the ML model, posts alerts
ml-model/     Training script, saved model, scaler and feature list
frontend/     React dashboard (Vite)
dataset/      Cleaned CICIDS2017 subset used for training
suricata/     Sample eve.json output
start.sh      Starts Suricata, backend, collector and dashboard
attack_demo.sh  Generates test traffic (single run or --loop)
keep_alerts.sh  Lighter continuous alert generator
```

## Running it

Tested on Ubuntu in VirtualBox, with Suricata installed and the network interface `enp0s3`.

```bash
# 1. Backend + collector dependencies
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install scikit-learn pandas numpy joblib requests

# 2. Frontend dependencies
cd ../frontend
npm install

# 3. Start everything (Suricata, API, collector, dashboard)
cd ..
sudo bash start.sh
```

> `start.sh` uses the absolute path `/home/vboxuser/Hybrid-NIDS-FYP`. Change it if your copy is somewhere else.

Then open:

- Dashboard: http://localhost:5173
- API docs (Swagger): http://localhost:8000/docs

Generate test traffic in another terminal:

```bash
sudo bash attack_demo.sh          # one round
sudo bash attack_demo.sh --loop   # every 20 seconds
```

### Useful commands

```bash
# Load alerts already in eve.json (instead of live mode)
cd collector && python collector.py --batch

# Check Suricata is writing events
wc -l /var/log/suricata/eve.json

# Restart Suricata cleanly
sudo pkill -9 suricata && sudo rm -f /var/run/suricata.pid /run/suricata.pid
sudo suricata -c /etc/suricata/suricata.yaml -i enp0s3 -D
```

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| POST | `/events` | Ingest an alert from the collector |
| GET | `/alerts` | List alerts, filter by severity, ML label, detection type or search text |
| GET | `/alerts/recent` | Latest N alerts for the live feed |
| GET | `/alerts/{id}` | One alert, including the raw Suricata JSON |
| GET | `/stats` | Totals by severity, ML label and detection type |

## Limitations and future work

- Logistic Regression on 8 features is a lightweight baseline. Tree-based models such as Random Forest or XGBoost, and more CICIDS2017 features, would likely improve accuracy.
- The model is binary (benign / attack) and does not name the attack type.
- CICIDS2017 traffic differs from a home VM network, so live ML results need tuning to reduce false positives.
- Running SQLmap and Nikto themselves against an intentionally vulnerable target (for example DVWA) would test detection more realistically than user-agent simulation.

## Author

**Salon Acharya**, BSc (Hons) Computer Science, University of Wolverhampton
GitHub: [@SalonAcharya](https://github.com/SalonAcharya)
