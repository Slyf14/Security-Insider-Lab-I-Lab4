#!/usr/bin/env python3
"""
XDP DDoS Detector Loader - uses pre-compiled object file
"""

import argparse
import sys
import time
import subprocess
import os
import json

def load_xdp(interface, obj_file):
    """Load XDP program using ip link"""
    try:
        cmd = ['ip', 'link', 'set', 'dev', interface, 'xdp', 'obj', obj_file, 'sec', 'xdp']
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Error loading XDP: {e.stderr}")
        return False

def unload_xdp(interface):
    """Unload XDP program"""
    try:
        cmd = ['ip', 'link', 'set', 'dev', interface, 'xdp', 'off']
        subprocess.run(cmd, capture_output=True, check=True)
        return True
    except:
        return False

def read_stats():
    """Read statistics from BPF map using bpftool"""
    try:
        cmd = ['bpftool', 'map', 'dump', 'name', 'stats', '-j']
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        data = json.loads(result.stdout)
        
        # Sum values across all CPUs for each key
        stats = {}
        for entry in data:
            key = entry['key']
            total = sum(cpu_val['value'] for cpu_val in entry['values'])
            stats[key] = total
        
        return stats.get(0, 0), stats.get(1, 0), stats.get(2, 0), stats.get(3, 0)
    except Exception as e:
        # If reading by name fails, the map might not be accessible
        # This can happen if running without proper permissions
        return 0, 0, 0, 0

def main():
    parser = argparse.ArgumentParser(description='Load XDP DDoS detector')
    parser.add_argument('-i', '--interface', required=True, help='Network interface')
    args = parser.parse_args()
    
    obj_file = 'xdp_ddos_detector.o'
    
    if not os.path.exists(obj_file):
        print(f"Error: {obj_file} not found. Run 'make' first.")
        sys.exit(1)
    
    print("="*60)
    print("XDP DDoS DETECTOR - KERNEL LEVEL")
    print("="*60)
    print(f"Interface: {args.interface}")
    print(f"Program: {obj_file}")
    print("\nLoading XDP program...")
    
    # Unload any existing XDP program first
    unload_xdp(args.interface)
    
    # Load BPF program
    if not load_xdp(args.interface, obj_file):
        print("✗ Failed to load XDP program")
        sys.exit(1)
    
    print("✓ XDP program loaded successfully")
    print("\n✓ XDP DDoS detector is now active!")
    print("  - Monitoring network traffic")
    print("  - Classifying flows in real-time")
    print("  - Dropping DDoS packets in kernel")
    
    # Monitor statistics
    print("\n" + "="*60)
    print("MONITORING - Press Ctrl+C to stop")
    print("="*60)
    print(f"\n{'Time':<10} {'Total':<12} {'BENIGN':<12} {'DDoS':<12} {'Dropped':<12}")
    print("-" * 60)
    
    try:
        while True:
            time.sleep(2)
            
            # Read statistics from BPF map
            total, benign, ddos, dropped = read_stats()
            
            timestamp = time.strftime("%H:%M:%S")
            print(f"{timestamp:<10} {total:<12} {benign:<12} {ddos:<12} {dropped:<12}")
    
    except KeyboardInterrupt:
        print("\n\nReceived stop signal...")
    
    # Cleanup
    print("Unloading XDP program...")
    if unload_xdp(args.interface):
        print("✓ XDP program unloaded")
    else:
        print("✗ Failed to unload (may need manual cleanup)")
        print(f"  Run: sudo ip link set dev {args.interface} xdp off")

if __name__ == '__main__':
    main()

