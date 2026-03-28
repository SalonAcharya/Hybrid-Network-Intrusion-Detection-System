#!/bin/bash
# ============================================================
# Hybrid NIDS - Complete Startup Script
# Starts: Suricata + Backend + Collector + Frontend
# ============================================================

echo ""
echo "============================================"
echo "   HYBRID NIDS - Starting All Services"
echo "============================================"
echo ""

# ── KILL EXISTING PROCESSES ──────────────────────────────────
echo "[1/5] Cleaning up existing processes..."
pkill -f "uvicorn app.main:app" 2>/dev/null
pkill -f "collector.py" 2>/dev/null
pkill -f "vite" 2>/dev/null
sleep 1
echo "      Done."

# ── SURICATA ─────────────────────────────────────────────────
echo "[2/5] Starting Suricata..."
if pgrep -x "suricata" > /dev/null; then
    echo "      Suricata already running. Skipping."
else
    sudo suricata -c /etc/suricata/suricata.yaml -i enp0s3 -D
    sleep 2
    echo "      Suricata started on enp0s3."
fi

# ── BACKEND ──────────────────────────────────────────────────
echo "[3/5] Starting FastAPI backend..."
cd /home/vboxuser/Hybrid-NIDS-FYP/backend
source .venv/bin/activate
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 &
sleep 4
echo "      Backend running at http://127.0.0.1:8000"

# ── COLLECTOR ────────────────────────────────────────────────
echo "[4/5] Starting collector (watching Suricata live)..."
cd /home/vboxuser/Hybrid-NIDS-FYP/collector
source /home/vboxuser/Hybrid-NIDS-FYP/backend/.venv/bin/activate
python collector.py &
sleep 1
echo "      Collector watching /var/log/suricata/eve.json"

# ── FRONTEND ─────────────────────────────────────────────────
echo "[5/5] Starting React frontend..."
cd /home/vboxuser/Hybrid-NIDS-FYP/frontend
npm run dev &
sleep 3
echo "      Dashboard at http://localhost:5173"

echo ""
echo "============================================"
echo "   ALL SERVICES RUNNING!"
echo "============================================"
echo ""
echo "   Dashboard : http://localhost:5173"
echo "   API Docs  : http://localhost:8000/docs"
echo "   Suricata  : watching enp0s3"
echo "   Collector : live mode (auto-updates)"
echo ""
echo "   To generate attacks:"
echo "   sudo bash ~/Hybrid-NIDS-FYP/attack_demo.sh"
echo ""
echo "   To test specific websites:"
echo "   curl -s http://testmynids.org/uid/index.html"
echo "   curl -s -A 'sqlmap/1.0' http://testmynids.org/uid/index.html"
echo "   sudo nmap -sS 10.0.2.2"
echo ""
echo "   Press Ctrl+C to stop all services"
echo "============================================"

# Keep script running so Ctrl+C stops everything
waitchmod +x ~/Hybrid-NIDS-FYP/start.sh