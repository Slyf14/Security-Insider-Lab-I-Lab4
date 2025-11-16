# Makefile for eBPF XDP DDoS Detector

CLANG := clang
LLC := llc
ARCH := $(shell uname -m | sed 's/x86_64/x86/')

BPF_CFLAGS := -target bpf -O2 -g -Wall

TARGET := xdp_ddos_detector
OBJ := $(TARGET).o

all: $(OBJ)

$(OBJ): $(TARGET).c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ)

.PHONY: all clean
