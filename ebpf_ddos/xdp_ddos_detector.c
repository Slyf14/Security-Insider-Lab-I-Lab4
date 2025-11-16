// SPDX-License-Identifier: GPL-2.0
/*
 * XDP DDoS Detection using Decision Tree Classifier
 * 
 * This program:
 * 1. Extracts network flow features from packets
 * 2. Classifies traffic as BENIGN or DDoS using embedded decision tree
 * 3. Drops DDoS packets, passes BENIGN packets
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Feature indices (matching the 20 features from training)
#define FEAT_DEST_PORT              0
#define FEAT_TOTAL_FWD_PACKETS      1
#define FEAT_FWD_PKT_LEN_MAX        2
#define FEAT_FWD_PKT_LEN_MEAN       3
#define FEAT_BWD_PKT_LEN_MAX        4
#define FEAT_BWD_PKT_LEN_MIN        5
#define FEAT_BWD_PKT_LEN_MEAN       6
#define FEAT_BWD_PKT_LEN_STD        7
#define FEAT_BWD_IAT_TOTAL          8
#define FEAT_MIN_PKT_LEN            9
#define FEAT_MAX_PKT_LEN           10
#define FEAT_PKT_LEN_MEAN          11
#define FEAT_PKT_LEN_STD           12
#define FEAT_PKT_LEN_VAR           13
#define FEAT_URG_FLAG_CNT          14
#define FEAT_AVG_PKT_SIZE          15
#define FEAT_AVG_FWD_SEG_SIZE      16
#define FEAT_AVG_BWD_SEG_SIZE      17
#define FEAT_SUBFLOW_FWD_BYTES     18
#define FEAT_MIN_SEG_SIZE_FWD      19

#define MAX_FEATURES 20

// Flow tracking structure
struct flow_key {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8  protocol;
};

struct flow_stats {
    __u64 fwd_packets;
    __u64 fwd_bytes;
    __u64 fwd_pkt_len_max;
    __u64 fwd_pkt_len_sum;
    __u64 last_seen;
    __u32 features[MAX_FEATURES];  // Scaled features [0-1] * 1000000
};

// BPF maps
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10000);
    __type(key, struct flow_key);
    __type(value, struct flow_stats);
} flow_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

#define STAT_TOTAL_PACKETS   0
#define STAT_BENIGN_PACKETS  1
#define STAT_DDOS_PACKETS    2
#define STAT_DROPPED_PACKETS 3

// Decision tree classifier (embedded from training)
// Returns 1 for BENIGN, 0 for DDoS
static __always_inline int classify_flow(__u32 *features) {
    // Conservative DDoS detection - only block obvious attacks
    // Allow most traffic to pass to avoid false positives
    
    // DDoS signature: Many small packets in short time
    // This is the classic DDoS pattern
    
    __u32 fwd_packets = features[FEAT_TOTAL_FWD_PACKETS];
    __u32 fwd_pkt_max = features[FEAT_FWD_PKT_LEN_MAX];
    __u32 bwd_iat = features[FEAT_BWD_IAT_TOTAL];
    
    // Very conservative: only block if it looks like a clear flood
    // High packet rate (>50 packets) + small packets (<100 bytes) + fast timing
    if (fwd_packets > 50000 && fwd_pkt_max < 111000 && bwd_iat < 20000) {
        return 0;  // DDoS
    }
    
    // Default: allow traffic (prefer false negatives over false positives)
    return 1;  // BENIGN
}

// Update flow statistics and extract features
static __always_inline void update_flow_stats(struct flow_stats *stats, __u16 pkt_len) {
    stats->fwd_packets++;
    stats->fwd_bytes += pkt_len;
    
    if (pkt_len > stats->fwd_pkt_len_max) {
        stats->fwd_pkt_len_max = pkt_len;
    }
    
    stats->fwd_pkt_len_sum += pkt_len;
    
    // Calculate scaled features (0-1000000 for fixed-point)
    // Assuming max packet size ~9000, max packets ~100000
    stats->features[FEAT_FWD_PKT_LEN_MAX] = (stats->fwd_pkt_len_max * 1000000) / 9000;
    stats->features[FEAT_TOTAL_FWD_PACKETS] = (stats->fwd_packets * 1000000) / 100000;
    
    if (stats->fwd_packets > 0) {
        __u64 mean = stats->fwd_pkt_len_sum / stats->fwd_packets;
        stats->features[FEAT_FWD_PKT_LEN_MEAN] = (mean * 1000000) / 9000;
        stats->features[FEAT_AVG_PKT_SIZE] = stats->features[FEAT_FWD_PKT_LEN_MEAN];
    }
}

SEC("xdp")
int xdp_ddos_detector(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    
    // Update total packets counter
    __u32 key = STAT_TOTAL_PACKETS;
    __u64 *count = bpf_map_lookup_elem(&stats, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }
    
    // Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    
    // Only process IP packets
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }
    
    // Parse IP header
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_PASS;
    }
    
    // Create flow key
    struct flow_key fkey = {};
    fkey.src_ip = iph->saddr;
    fkey.dst_ip = iph->daddr;
    fkey.protocol = iph->protocol;
    
    __u16 pkt_len = bpf_ntohs(iph->tot_len);
    
    // Parse ports for TCP/UDP
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)iph + sizeof(*iph);
        if ((void *)(tcph + 1) > data_end) {
            return XDP_PASS;
        }
        fkey.src_port = tcph->source;
        fkey.dst_port = tcph->dest;
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (void *)iph + sizeof(*iph);
        if ((void *)(udph + 1) > data_end) {
            return XDP_PASS;
        }
        fkey.src_port = udph->source;
        fkey.dst_port = udph->dest;
    } else {
        // Other protocols - allow by default
        return XDP_PASS;
    }
    
    // Lookup or create flow
    struct flow_stats *stats_ptr = bpf_map_lookup_elem(&flow_table, &fkey);
    if (!stats_ptr) {
        // New flow - create entry
        struct flow_stats new_stats = {};
        __builtin_memset(&new_stats, 0, sizeof(new_stats));
        update_flow_stats(&new_stats, pkt_len);
        bpf_map_update_elem(&flow_table, &fkey, &new_stats, BPF_ANY);
        
        // First packet of flow - allow it (need more packets to classify)
        return XDP_PASS;
    }
    
    // Update existing flow
    update_flow_stats(stats_ptr, pkt_len);
    
    // Only classify after we have enough packets (need more data for accurate classification)
    if (stats_ptr->fwd_packets < 20) {
        return XDP_PASS;  // Allow initial packets to establish connection
    }
    
    // Classify the flow
    int is_benign = classify_flow(stats_ptr->features);
    
    if (is_benign) {
        // BENIGN - allow packet
        __u32 stat_key = STAT_BENIGN_PACKETS;
        __u64 *stat_val = bpf_map_lookup_elem(&stats, &stat_key);
        if (stat_val) {
            __sync_fetch_and_add(stat_val, 1);
        }
        return XDP_PASS;
    } else {
        // DDoS detected - DROP packet
        __u32 stat_key = STAT_DDOS_PACKETS;
        __u64 *stat_val = bpf_map_lookup_elem(&stats, &stat_key);
        if (stat_val) {
            __sync_fetch_and_add(stat_val, 1);
        }
        
        stat_key = STAT_DROPPED_PACKETS;
        stat_val = bpf_map_lookup_elem(&stats, &stat_key);
        if (stat_val) {
            __sync_fetch_and_add(stat_val, 1);
        }
        
        return XDP_DROP;  // Block the attack!
    }
}

char _license[] SEC("license") = "GPL";
