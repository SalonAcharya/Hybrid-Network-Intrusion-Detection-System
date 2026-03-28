#!/bin/bash
# ============================================================
# attack_demo.sh — Friendly attacks to trigger Suricata alerts
# Run this on your Ubuntu VM ONLY (safe, legal, local only)
#
# Usage:
#   sudo bash attack_demo.sh          → run once
#   sudo bash attack_demo.sh --loop   → run continuously (viva demo)
# ============================================================

echo "============================================"
echo "  Hybrid NIDS - Attack Demo Script"
echo "============================================"

# ── SINGLE ROUND OF ATTACKS ──────────────────────────────────
run_attacks() {
    echo ""
    echo "[$(date '+%H:%M:%S')] Running attack simulation..."

    # 1. Suricata signature triggers (most reliable)
    echo "  [1] Sending suspicious HTTP requests..."
    curl -s "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "sqlmap/1.0" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "Nikto/2.1.6" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "masscan" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "zgrab" "http://testmynids.org/uid/index.html" -o /dev/null

    # 2. Port scan (triggers ET SCAN rules)
    echo "  [2] Running nmap scan..."
    nmap -sS -F 10.0.2.2 2>/dev/null || nmap -F 10.0.2.2

    # 3. DNS queries (triggers DNS rules)
    echo "  [3] Suspicious DNS queries..."
    for domain in malware.com exploit.kit evil.cc phishing.net; do
        dig $domain @8.8.8.8 +short 2>/dev/null || nslookup $domain 2>/dev/null
    done

    # 4. Rapid TCP connection attempts
    echo "  [4] Rapid TCP connection attempts..."
    for port in 22 23 25 80 443 3306 5432 8080 8443; do
        nc -z -w1 10.0.2.2 $port 2>/dev/null
    done

    echo "  Done! Check dashboard for new alerts."
}

# ── MODE SELECTION ────────────────────────────────────────────
if [ "$1" == "--loop" ]; then
    echo "  Mode: CONTINUOUS LOOP (Ctrl+C to stop)"
    echo "  Alerts will appear every 20 seconds"
    echo "============================================"

    count=0
    while true; do
        count=$((count + 1))
        echo ""
        echo "--- Round $count ---"
        run_attacks
        echo "  Waiting 20 seconds before next round..."
        sleep 20
    done

else
    echo "  Mode: SINGLE RUN"
    echo "  Tip: use --loop flag for continuous viva demo"
    echo "============================================"
    run_attacks
    echo ""
    echo "============================================"
    echo "  Attack complete! Dashboard auto-updates."
    echo "  For continuous demo: sudo bash attack_demo.sh --loop"
    echo "============================================"
fi