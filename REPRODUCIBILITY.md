enp0s3(2) generic id XXX

# Reproducibility Guide: XDP DDoS Detection System

This guide provides clear, step-by-step instructions to set up, build, deploy, and test the XDP DDoS Detection System.

## System Requirements
- **Linux**: Ubuntu 22.04 LTS or similar
- **Kernel**: 5.15+ (with eBPF/XDP support)
- **CPU**: 2+ cores
- **RAM**: 4GB minimum
- **Network**: Ethernet or wireless interface

## Prerequisites
Install the following packages:

```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y build-essential clang llvm linux-headers-$(uname -r) libbpf-dev bpftool iproute2 jq python3 python3-pip
pip3 install scikit-learn pandas numpy joblib matplotlib
```

Verify installations:
```bash
uname -r          # Kernel version (should be 5.15+)
clang --version   # Clang (should be 14.0+)
bpftool version   # bpftool (should be v5.15+)
python3 --version # Python (should be 3.10+)
```

## Project Setup
Clone the repository and verify structure:

```bash
git clone https://github.com/Slyf14/Security-Insider-Lab-I-Lab4.git
cd Security-Insider-Lab-I-Lab4
tree -L 2
```

You should see folders: `ebpf_ddos/`, `dashboard/`, `classifier_results/`, `preprocessing_results/` and files: `README.md`, `REPRODUCIBILITY.md`, etc.

## Build the XDP Program

```bash
cd ebpf_ddos
make
```
Check for `xdp_ddos_detector.o` and verify:
```bash
file xdp_ddos_detector.o
# Should show: ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV)
```

Make scripts executable:
```bash
chmod +x monitor_stats.sh monitor_xdp.sh
```

## Deploy the XDP Program

Identify your network interface:
```bash
ip link show
# Example: wlo1, enp3s0, eth0
```

Load the XDP program (replace `<interface>` with your interface name):
```bash
sudo ip link set dev <interface> xdp obj xdp_ddos_detector.o sec xdp
```

Verify XDP and BPF maps:
```bash
sudo bpftool net show
sudo bpftool map show
# Look for 'stats' and 'flow_table' maps
```

## Run and Test the System

### Terminal Monitoring
```bash
sudo ./monitor_stats.sh
# Shows live packet statistics
```

### Web Dashboard
Open a new terminal:
```bash
cd ../dashboard
sudo python3 dashboard_server.py
# Access http://localhost:8080 in your browser
```

### Generate Traffic
Open a browser and visit websites, or run:
```bash
ping -c 5 8.8.8.8
```
Monitor output for increasing packet and BENIGN counters.

## Retrain the Classifier (Optional)

To retrain the decision tree model:
```bash
python3 train_decision_tree.py
# Updates classifier_results/tree_structure.c
cd ebpf_ddos
make clean && make
# Reload XDP program as above
```

## Stopping and Cleanup

Unload XDP program:
```bash
sudo ip link set dev <interface> xdp off
```
Stop monitor/dashboard with `Ctrl+C`.
Remove compiled objects (optional):
```bash
cd ebpf_ddos
make clean
```

## Expected Results
- XDP program processes packets and classifies flows in kernel space
- Terminal and dashboard show live statistics
- BENIGN traffic increases with normal usage; DDoS/dropped counters remain at 0 unless attack traffic is present

