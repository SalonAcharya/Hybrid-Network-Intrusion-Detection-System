#!/bin/bash
# ============================================================
# keep_alerts.sh — Continuous alert generator for demo/viva
# ============================================================

echo "============================================"
echo "  HYBRID NIDS - Live Attack Simulator"
echo "  Press Ctrl+C to stop"
echo "============================================"
echo ""

count=0
while true; do
    count=$((count + 1))
    echo "[Round $count] $(date '+%H:%M:%S') — Generating attacks..."

    curl -s "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "sqlmap/1.0" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "Nikto/2.1.6" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "masscan" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "zgrab" "http://testmynids.org/uid/index.html" -o /dev/null

    echo "  Done. Next round in 15 seconds..."
    sleep 15
done