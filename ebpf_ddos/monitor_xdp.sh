#!/bin/bash
# Simple shell script to monitor XDP statistics
# This runs with sudo so bpftool has proper permissions

INTERFACE=$1

if [ -z "$INTERFACE" ]; then
    echo "Usage: sudo ./monitor_xdp.sh <interface>"
    exit 1
fi

echo "============================================================"
echo "XDP DDoS DETECTOR - KERNEL LEVEL"
echo "============================================================"
echo "Interface: $INTERFACE"
echo "Program: xdp_ddos_detector.o"
echo ""
echo "Loading XDP program..."

# Unload any existing XDP program
ip link set dev $INTERFACE xdp off 2>/dev/null

# Load XDP program
if ip link set dev $INTERFACE xdp obj xdp_ddos_detector.o sec xdp; then
    echo "✓ XDP program loaded successfully"
    echo ""
    echo "✓ XDP DDoS detector is now active!"
    echo "  - Monitoring network traffic"
    echo "  - Classifying flows in real-time"
    echo "  - Dropping DDoS packets in kernel"
else
    echo "✗ Failed to load XDP program"
    exit 1
fi

echo ""
echo "============================================================"
echo "MONITORING - Press Ctrl+C to stop"
echo "============================================================"
echo ""
printf "%-10s %-12s %-12s %-12s %-12s\n" "Time" "Total" "BENIGN" "DDoS" "Dropped"
echo "------------------------------------------------------------"

# Trap Ctrl+C to clean up
trap cleanup INT

cleanup() {
    echo ""
    echo ""
    echo "Received stop signal..."
    echo "Unloading XDP program..."
    if ip link set dev $INTERFACE xdp off; then
        echo "✓ XDP program unloaded"
    else
        echo "✗ Failed to unload (may need manual cleanup)"
        echo "  Run: sudo ip link set dev $INTERFACE xdp off"
    fi
    exit 0
}

# Monitor loop
while true; do
    # Get current time
    TIME=$(date +%H:%M:%S)
    
    # Read stats from BPF map
    STATS=$(bpftool map dump name stats -j 2>/dev/null)
    
    if [ $? -eq 0 ]; then
        # Parse JSON and sum per-CPU values
        TOTAL=$(echo "$STATS" | jq -r '[.[] | select(.key==0) | .values[].value] | add // 0')
        BENIGN=$(echo "$STATS" | jq -r '[.[] | select(.key==1) | .values[].value] | add // 0')
        DDOS=$(echo "$STATS" | jq -r '[.[] | select(.key==2) | .values[].value] | add // 0')
        DROPPED=$(echo "$STATS" | jq -r '[.[] | select(.key==3) | .values[].value] | add // 0')
        
        printf "%-10s %-12s %-12s %-12s %-12s\n" "$TIME" "$TOTAL" "$BENIGN" "$DDOS" "$DROPPED"
    else
        printf "%-10s %-12s %-12s %-12s %-12s\n" "$TIME" "ERROR" "N/A" "N/A" "N/A"
    fi
    
    sleep 2
done
