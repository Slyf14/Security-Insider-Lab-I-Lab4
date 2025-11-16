# XDP DDoS Detection System

A real time kernel level DDoS detection and mitigation system using eBPF/XDP with an embedded machine learning classifier.

## 1. Packet Capture (Kernel Level)
Packets are intercepted at the earliest possible point using an XDP hook attached directly to the network interface driver. This provides zero copy access and very low latency.

## 2. Feature Extraction (Kernel Level)
CICFlowMeter is not used because it operates in user space.  
Flow tracking and feature extraction are implemented directly in the XDP program using BPF hash maps.  
Each flow is identified using a 5-tuple and 20 selected features (since we selected 20 top features in the previous lab) which are computed inside the kernel.

## 3. Machine Learning Classifier (Kernel Level)
A Decision Tree model was trained then converted to C as a set of nested if-else statements.  
The classifier runs entirely in kernel space under eBPF constraints.

## 4. Filtering Mechanism (Kernel Level)
After classification, packets are either passed or dropped directly within the XDP program.  
Benign traffic continues through the network stack while DDoS traffic is dropped immediately.

## 5. Dashboard (User Space)
A lightweight web dashboard reads statistics from BPF maps every two seconds.  
It displays real time packet statistics, flow details and classification results.

## Best Case Implementation
The classifier operates in kernel space.  
The packet filter operates in kernel space.  

## Summary
The entire detection pipeline is implemented in the kernel:

Packet → XDP → Feature Extraction → ML Classification → Pass or Drop

Only the frontend is done in user space, monitoring can be done by running '~/lab4/ebpf_ddos$ sudo ./monitor_stats.sh' enabling real time DDoS detection.

## Authors
Wassim Bejaoui and Sofian Yadir