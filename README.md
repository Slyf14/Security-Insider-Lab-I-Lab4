
# XDP DDoS Detection System

This project implements a real-time, kernel-level DDoS detection and mitigation system using eBPF/XDP and an embedded machine learning classifier.

## Features
- **Packet Capture (Kernel Level):**
	- Packets are intercepted at the earliest point using XDP, providing low latency and zero-copy access.
- **Feature Extraction (Kernel Level):**
	- Flow tracking and feature extraction are performed in the kernel using BPF hash maps. Each flow is identified by a 5-tuple and 20 selected features.
- **Machine Learning Classifier (Kernel Level):**
	- A decision tree model is trained in Python, converted to C, and embedded in the XDP program. Classification occurs entirely in kernel space.
- **Filtering Mechanism (Kernel Level):**
	- Packets are classified as BENIGN or DDoS and either passed or dropped in the kernel.
- **Dashboard (User Space):**
	- A web dashboard and terminal monitor display real-time statistics and flow details by reading BPF maps.

## System Architecture

		Packet → XDP → Feature Extraction → ML Classification → Pass or Drop

## Usage Overview
1. **Build the XDP program:**
		- Compile the kernel code in `ebpf_ddos/` using `make`.
2. **Load the XDP program:**
		- Attach the compiled program to your network interface using `ip link set dev <interface> xdp obj xdp_ddos_detector.o sec xdp`.
3. **Monitor statistics:**
		- Use `monitor_stats.sh` for terminal monitoring or launch the web dashboard for real-time visualization.
4. **Retrain the classifier (optional):**
		- Use `train_decision_tree.py` to retrain the decision tree and update the C code if needed.

## Authors
Wassim Bejaoui and Sofian Yadir