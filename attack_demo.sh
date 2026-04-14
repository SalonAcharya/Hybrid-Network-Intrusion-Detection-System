#!/bin/bash
# ============================================================
# attack_demo.sh — Friendly attacks to trigger Suricata alerts
# Run this on your Ubuntu VM ONLY (safe, legal, local only)
#
# All websites used are LEGITIMATE IDS testing resources:
#
#   testmynids.org   — purpose-built IDS test site by security
#                      community. Returns uid=0(root) response
#                      to trigger GPL ATTACK_RESPONSE rule.
#
#   nmap.org         — official Nmap project website. Scanning
#                      with various agents triggers ET SCAN rules.
#
#   example.com      — IANA reserved domain for testing purposes.
#                      Safe to use for HTTP request tests.
#
#   10.0.2.2         — VirtualBox host gateway. Safe to scan
#                      on your own local VM network.
#
# Usage:
#   sudo bash attack_demo.sh          → run once
#   sudo bash attack_demo.sh --loop   → run continuously (viva)
# ============================================================

echo "============================================"
echo "  Hybrid NIDS - Attack Demo Script"
echo "============================================"

run_attacks() {
    echo ""
    echo "[$(date '+%H:%M:%S')] Running attack simulation..."

    # ── 1. testmynids.org — legitimate IDS test site ──────────
    # Purpose: triggers GPL ATTACK_RESPONSE id check returned root
    echo "  [1] testmynids.org — IDS test site..."
    curl -s "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "sqlmap/1.0" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "Nikto/2.1.6" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "masscan/1.0" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "zgrab/0.x" "http://testmynids.org/uid/index.html" -o /dev/null

    # ── 2. Suspicious user agents — triggers ET USER_AGENT rules
    echo "  [2] Suspicious user agent requests..."
    curl -s -A "python-requests/2.0" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "Go-http-client/1.1" "http://testmynids.org/uid/index.html" -o /dev/null
    curl -s -A "Mozilla/4.0 (compatible; MSIE 6.0)" "http://example.com" -o /dev/null

    # ── 3. Nmap port scan — triggers ET SCAN rules ────────────
    # Scanning your own VirtualBox gateway (safe, local only)
    echo "  [3] Port scan on local gateway..."
    nmap -sS -F 10.0.2.2 2>/dev/null || nmap -F 10.0.2.2 2>/dev/null

    # ── 4. DNS queries for suspicious domains ─────────────────
    # Triggers ET DNS rules for known bad TLDs
    echo "  [4] Suspicious DNS queries..."
    for domain in malware.com exploit.kit evil.cc phishing.net botnet.ru; do
        dig $domain @8.8.8.8 +short +time=2 2>/dev/null || true
    done

    # ── 5. Rapid TCP connection attempts ──────────────────────
    # Triggers connection scan rules
    echo "  [5] Rapid TCP connection attempts..."
    for port in 22 23 25 3306 5432 6379 27017; do
        nc -z -w1 10.0.2.2 $port 2>/dev/null || true
    done

    echo "  Done! Dashboard updates in ~3 seconds."
}

# ── MODE SELECTION ────────────────────────────────────────────
if [ "$1" == "--loop" ]; then
    echo "  Mode: CONTINUOUS LOOP (Ctrl+C to stop)"
    echo "  New alerts every ~20 seconds"
    echo "  All test targets are legitimate IDS test resources"
    echo "============================================"

    count=0
    while true; do
        count=$((count + 1))
        echo ""
        echo "--- Round $count ---"
        run_attacks
        echo "  Waiting 20 seconds..."
        sleep 20
    done

else
    echo "  Mode: SINGLE RUN"
    echo "  Tip: sudo bash attack_demo.sh --loop  for viva demo"
    echo "============================================"
    run_attacks
    echo ""
    echo "============================================"
    echo "  Attack complete! Check your dashboard."
    echo "  For continuous viva demo:"
    echo "  sudo bash attack_demo.sh --loop"
    echo "============================================"
fi