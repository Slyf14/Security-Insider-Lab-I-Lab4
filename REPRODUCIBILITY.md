# Reproducibility Guide

This guide provides step-by-step instructions to reproduce the XDP DDoS Detection System from scratch.

## System Requirements

### Operating System
- **Linux Distribution**: Ubuntu 22.04 LTS (or similar)
- **Kernel Version**: 5.15+ (with eBPF/XDP support)
- **Architecture**: x86_64

### Hardware Requirements
- CPU: 2+ cores
- RAM: 4GB minimum
- Network: Ethernet interface

## Prerequisites Installation

### 1. Update System

```bash
sudo apt-get update
sudo apt-get upgrade -y
```

### 2. Install Build Tools

```bash
# Essential build tools
sudo apt-get install -y build-essential

# Clang/LLVM for BPF compilation
sudo apt-get install -y clang llvm

# Linux kernel headers (required for BPF)
sudo apt-get install -y linux-headers-$(uname -r)

# libbpf development library
sudo apt-get install -y libbpf-dev
```

### 3. Install BPF Tools

```bash
# BPF tools for debugging and inspection
sudo apt-get install -y bpftool

# Network tools
sudo apt-get install -y iproute2
```

### 4. Install JSON Parser (for monitoring)

```bash
# jq for JSON parsing in shell scripts
sudo apt-get install -y jq
```

### 5. Install Python Dependencies

```bash
# Python 3 (should be pre-installed on Ubuntu 22.04)
sudo apt-get install -y python3 python3-pip

# Python packages for ML training
pip3 install scikit-learn pandas numpy joblib

# Optional: matplotlib for visualization
pip3 install matplotlib
```

### 6. Verify Installations

```bash
# Check kernel version (must be 5.15+)
uname -r

# Check clang version
clang --version

# Check bpftool
bpftool version

# Check Python
python3 --version
```

Expected output:
- Kernel: 5.15.0 or higher
- Clang: 14.0.0 or higher
- bpftool: v5.15 or higher
- Python: 3.10 or higher

## Repository Setup

### 1. Clone the Repository

```bash
cd ~/Desktop
git clone <your-repository-url> lab4
cd lab4
```

### 2. Verify Project Structure

```bash
tree -L 2
```

You should see:
```
lab4/
├── README.md
├── REPRODUCIBILITY.md
├── train_decision_tree.py
├── classifier_results/
│   ├── decision_tree_for_ebpf.pkl
│   └── tree_structure.c
├── preprocessing_results/
│   ├── 20_best_processed_dataset_features.csv
│   └── 20_selected_best_features.txt
├── ebpf_ddos/
│   ├── xdp_ddos_detector.c
│   ├── Makefile
│   ├── monitor_stats.sh
│   └── monitor_xdp.sh
└── dashboard/
    ├── dashboard_server.py
    └── dashboard.html
```

## Build Process

### 1. Compile XDP Program

```bash
cd ebpf_ddos/
make
```

**Expected Output:**
```
clang -target bpf -O2 -g -Wall -c xdp_ddos_detector.c -o xdp_ddos_detector.o
```

**Verify Compilation:**
```bash
ls -lh xdp_ddos_detector.o
file xdp_ddos_detector.o
```

Expected: "xdp_ddos_detector.o: ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV)"

### 2. Make Scripts Executable

```bash
chmod +x monitor_stats.sh
chmod +x monitor_xdp.sh
```

## Deployment

### 1. Identify Network Interface

```bash
ip link show
```

Look for your main network interface (e.g., `eth0`, `enp0s3`, `wlp3s0`).

**For the rest of this guide, replace `enp0s3` with your interface name.**

### 2. Load XDP Program

```bash
sudo ip link set dev enp0s3 xdp obj xdp_ddos_detector.o sec xdp
```

**Verify XDP is Loaded:**
```bash
sudo bpftool net show
```

Expected output:
```
xdp:
enp0s3(2) generic id XXX
```

### 3. Verify BPF Maps Created

```bash
sudo bpftool map show
```

You should see two maps:
- `stats` (percpu_array, 4 entries)
- `flow_table` (lru_hash, 10000 entries)

## Running the System

### Option 1: Terminal Monitoring (Recommended for Testing)

```bash
cd ~/Desktop/lab4/ebpf_ddos
sudo ./monitor_stats.sh
```

**Expected Output:**
```
============================================================
XDP DDoS DETECTOR - STATISTICS MONITOR
============================================================

Time       Total        BENIGN       DDoS         Dropped     
------------------------------------------------------------
17:30:15   0            0            0            0           
17:30:17   45           12           0            0           
17:30:19   128          67           0            0           
```

Press `Ctrl+C` to stop monitoring.

### Option 2: Web Dashboard (Recommended for Production)

**Terminal 1 - Start Dashboard Server:**
```bash
cd ~/Desktop/lab4/dashboard
sudo python3 dashboard_server.py
```

**Expected Output:**
```
============================================================
XDP DDoS Detector - Web Dashboard Server
============================================================
Server running at: http://localhost:8080
Dashboard: http://localhost:8080/dashboard.html

Press Ctrl+C to stop the server
```

**Terminal 2 - Open Web Browser:**
```bash
# If on desktop environment
xdg-open http://localhost:8080

# Or manually open browser and navigate to:
# http://localhost:8080
```

The dashboard will show:
- Total Packets counter
- Benign Traffic counter
- DDoS Detected counter
- Packets Dropped counter
- Active Flows table with classifications

## Testing the System

### 1. Generate Normal Traffic

Open a web browser and visit websites:
```bash
firefox &
# Visit: google.com, youtube.com, github.com
```

**Expected Behavior:**
- Total packets increase
- Benign traffic increases
- DDoS and Dropped remain at 0

### 2. Check Flow Classification

In the dashboard, you should see flows in the table with:
- Source/Destination IPs and Ports
- Protocol (TCP/UDP)
- Result: BENIGN (for normal traffic)

Flows with <20 packets will show "N/A" (not yet classified).

### 3. Manual Stats Check

```bash
# Find stats map ID
sudo bpftool map show | grep stats

# Dump stats (replace XX with map ID)
sudo bpftool map dump id XX
```

Expected output:
```json
[{
    "key": 0,
    "values": [{
        "cpu": 0,
        "value": 1523
    }]
},{
    "key": 1,
    "values": [{
        "cpu": 0,
        "value": 987
    }]
}]
```

## Stopping the System

### 1. Stop Dashboard (if running)

Press `Ctrl+C` in the dashboard server terminal.

### 2. Stop Terminal Monitor (if running)

Press `Ctrl+C` in the monitor terminal.

### 3. Unload XDP Program

```bash
sudo ip link set dev enp0s3 xdp off
```

**Verify Unloaded:**
```bash
sudo bpftool net show
```

XDP should no longer be listed for your interface.

## Training the Model (Optional)

If you want to retrain the decision tree model:

### 1. Prepare Dataset

Place your CIC-IDS2017 dataset CSV in the project root or update the path in `train_decision_tree.py`.

### 2. Run Training Script

```bash
cd ~/Desktop/lab4
python3 train_decision_tree.py
```

**Expected Output:**
```
Loading dataset...
Training simplified decision tree for eBPF...
Model Accuracy: 0.9981
Number of nodes: 31
Max depth: 8

Top features:
  Fwd Packet Length Max                    0.5773
  Total Length of Fwd Packets              0.4221

Saved model to: classifier_results/decision_tree_for_ebpf.pkl
```

### 3. Rebuild XDP Program

After retraining, if you modified the decision tree logic in C:

```bash
cd ebpf_ddos/
make clean
make
```

Then reload the XDP program (see Deployment section).

## Troubleshooting

### Problem: "Permission denied" when loading XDP

**Solution:** Use `sudo` for all XDP operations.

### Problem: "Invalid argument" when loading XDP

**Possible Causes:**
1. Wrong interface name
2. XDP already loaded
3. Compilation error

**Solutions:**
```bash
# Check interface exists
ip link show

# Unload existing XDP
sudo ip link set dev enp0s3 xdp off

# Recompile
cd ebpf_ddos/
make clean && make
```

### Problem: "File not found" errors in dashboard

**Solution:** Ensure you run the dashboard server from the `dashboard/` directory:
```bash
cd ~/Desktop/lab4/dashboard
sudo python3 dashboard_server.py
```

### Problem: Stats showing all zeros

**Possible Causes:**
1. No traffic flowing
2. XDP not properly loaded
3. Wrong map being read

**Solutions:**
```bash
# Generate traffic
ping -c 5 8.8.8.8

# Check XDP is loaded
sudo bpftool net show

# Manually check stats
sudo bpftool map dump name stats
```

### Problem: Dashboard not accessible

**Solutions:**
```bash
# Check if server is running
ps aux | grep dashboard_server

# Check port is not in use
sudo netstat -tlnp | grep 8080

# Try different port (edit dashboard_server.py)
```

### Problem: "jq: command not found"

**Solution:**
```bash
sudo apt-get install -y jq
```

### Problem: Kernel version too old

**Solution:** Upgrade kernel or use a newer Linux distribution.
```bash
# Check kernel version
uname -r

# If < 5.15, consider upgrading
sudo apt-get install linux-generic-hwe-22.04
```

## Performance Tuning

### 1. Increase Flow Table Size

Edit `ebpf_ddos/xdp_ddos_detector.c`:
```c
// Change max_entries value
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 50000);  // Increase from 10000
    // ...
} flow_table SEC(".maps");
```

Recompile and reload.

### 2. Adjust Classification Threshold

Edit `ebpf_ddos/xdp_ddos_detector.c`:
```c
// Change minimum packets before classification
if (stats_ptr->fwd_packets < 10) {  // Reduce from 20
    return XDP_PASS;
}
```

Recompile and reload.

### 3. Modify DDoS Detection Thresholds

Edit the `classify_flow()` function in `xdp_ddos_detector.c` to adjust sensitivity.

## Verification Checklist

- [ ] All prerequisites installed
- [ ] Repository cloned successfully
- [ ] XDP program compiled without errors
- [ ] XDP program loaded to network interface
- [ ] BPF maps visible in `bpftool map show`
- [ ] Monitor script shows live statistics
- [ ] Dashboard accessible at http://localhost:8080
- [ ] Normal traffic classified as BENIGN
- [ ] Flow table populated with active connections

## Expected Results

After following this guide, you should have:

1. **Working XDP Program**: Attached to network interface, processing packets
2. **Live Statistics**: Terminal or web dashboard showing real-time packet counts
3. **Flow Classification**: Active flows classified as BENIGN for normal traffic
4. **High Accuracy**: 99.81% detection rate based on trained model
5. **Low Latency**: Microsecond-level packet processing
6. **Kernel-Level Filtering**: DDoS packets dropped before reaching network stack

## Additional Resources

### Useful Commands

```bash
# List all BPF programs
sudo bpftool prog show

# List all BPF maps
sudo bpftool map show

# Dump specific map
sudo bpftool map dump id <map_id>

# Show XDP attachments
sudo bpftool net show

# Monitor network traffic
sudo tcpdump -i enp0s3 -c 100

# Check kernel logs for XDP
sudo dmesg | grep -i xdp
```

### Files to Check for Errors

1. **Compilation errors**: Check terminal output during `make`
2. **Runtime errors**: `sudo dmesg | tail -50`
3. **Server errors**: Check dashboard_server.py output
4. **Script errors**: Run with `bash -x monitor_stats.sh` for debug mode

## Support

If you encounter issues not covered in this guide:

1. Check kernel logs: `sudo dmesg | tail`
2. Verify all prerequisites are installed
3. Ensure sufficient permissions (use `sudo`)
4. Check interface name matches your system

## Cleanup

To completely remove the XDP program and clean up:

```bash
# Unload XDP
sudo ip link set dev enp0s3 xdp off

# Stop dashboard server (Ctrl+C)

# Remove compiled objects (optional)
cd ~/Desktop/lab4/ebpf_ddos
make clean
```

**Tested On**:
- Ubuntu 22.04 LTS
- Kernel 5.15.0
- VirtualBox VM (4GB RAM, 2 CPU cores)

**Last Updated**: November 2025
