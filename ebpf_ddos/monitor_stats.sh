#!/bin/bash
# Robust XDP stats monitor

echo "============================================================"
echo "XDP DDoS DETECTOR - STATISTICS MONITOR"
echo "============================================================"
echo ""
printf "%-10s %-12s %-12s %-12s %-12s\n" "Time" "Total" "BENIGN" "DDoS" "Dropped"
echo "------------------------------------------------------------"

while true; do
    TIME=$(date +%H:%M:%S)
    # Get stats map ID by name
    MAP_ID=$(sudo bpftool map show | grep 'name stats' | awk '{print $1}' | tr -d ':')
    # Dump stats
    STATS=$(sudo bpftool map dump id $MAP_ID -j 2>/dev/null)
    # Parse and sum per-CPU values
    TOTAL=$(echo "$STATS" | jq -r '[.[] | select(.formatted.key==0) | .formatted.values[].value] | add // 0')
    BENIGN=$(echo "$STATS" | jq -r '[.[] | select(.formatted.key==1) | .formatted.values[].value] | add // 0')
    DDOS=$(echo "$STATS" | jq -r '[.[] | select(.formatted.key==2) | .formatted.values[].value] | add // 0')
    DROPPED=$(echo "$STATS" | jq -r '[.[] | select(.formatted.key==3) | .formatted.values[].value] | add // 0')
    printf "%-10s %-12s %-12s %-12s %-12s\n" "$TIME" "$TOTAL" "$BENIGN" "$DDOS" "$DROPPED"
    sleep 2
done