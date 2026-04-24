#ifndef XDP_SHIELDLB_KERN_H
#define XDP_SHIELDLB_KERN_H

#include "../src/vmlinux.h"

/* Ethernet constants not available in vmlinux.h */
#define ETH_ALEN 6
#define ETH_P_IP 0x0800

#define MAX_BACKENDS 64
#define MAGLEV_TABLE_SIZE 257
#define RATE_LIMIT_NS 1000000000ULL
#define RATE_LIMIT_PACKETS 1000
#define VERDICT_WINDOW_NS 3000000000ULL

enum rule_action {
    RULE_ALLOW = 0,
    RULE_DROP = 1,
};

struct verdict_entry {
    __u64 seen_at_ns;
    __u8 action;
    __u8 pad[7];
};

struct rate_limit_entry {
    __u64 window_start_ns;
    __u32 packet_count;
    __u32 pad;
};

struct port_rule_key {
    __u16 port;
    __u8 proto;
    __u8 pad;
};

struct backend {
    __u32 id;
    __u32 ifindex;
    __u32 ipv4;
    __u8 mac[6];
    __u16 pad16;
};

struct maglev_slot {
    __u32 backend_id;
};

struct config {
    __u32 maglev_size;
    __u32 rate_limit_pps;
    __u64 verdict_window_ns;
};

#endif
