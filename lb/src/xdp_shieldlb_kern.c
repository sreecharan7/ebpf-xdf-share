#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "../include/xdp_shieldlb_kern.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct verdict_entry);
} verdict_cache SEC(".maps");

struct ip_lpm_key {
    __u32 prefixlen;
    __u32 ipv4;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ip_lpm_key);
    __type(value, __u8);
} ip_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct port_rule_key);
    __type(value, __u8);
} port_proto_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct rate_limit_entry);
} rate_limits SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAGLEV_TABLE_SIZE);
    __type(key, __u32);
    __type(value, struct maglev_slot);
} maglev_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend);
} backends SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, __u32);
} tx_ports SEC(".maps");

static __always_inline int parse_ipv4(void *data, void *data_end,
                                      struct iphdr **iphdr,
                                      struct ethhdr **ethhdr)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return -1;
    }

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
        return -1;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        return -1;
    }

    if (ip->ihl < 5) {
        return -1;
    }

    if ((void *)ip + (ip->ihl * 4) > data_end) {
        return -1;
    }

    *iphdr = ip;
    *ethhdr = eth;
    return 0;
}

static __always_inline int extract_l4(void *data_end, struct iphdr *ip,
                                      __u16 *dst_port, __u8 *proto)
{
    *dst_port = 0;
    *proto = ip->protocol;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
        if ((void *)(tcp + 1) > data_end) {
            return -1;
        }
        *dst_port = bpf_ntohs(tcp->dest);
        return 0;
    }

    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip->ihl * 4;
        if ((void *)(udp + 1) > data_end) {
            return -1;
        }
        *dst_port = bpf_ntohs(udp->dest);
        return 0;
    }

    if (ip->protocol == IPPROTO_ICMP) {
        return 0;
    }

    return -1;
}

static __always_inline bool cached_drop(__u32 src_ip, __u64 now_ns, __u64 window_ns)
{
    struct verdict_entry *cached = bpf_map_lookup_elem(&verdict_cache, &src_ip);
    if (!cached) {
        return false;
    }

    if (now_ns - cached->seen_at_ns > window_ns) {
        return false;
    }

    return cached->action == RULE_DROP;
}

static __always_inline void remember_verdict(__u32 src_ip, __u64 now_ns, __u8 action)
{
    struct verdict_entry entry = {
        .seen_at_ns = now_ns,
        .action = action,
    };

    bpf_map_update_elem(&verdict_cache, &src_ip, &entry, BPF_ANY);
}

static __always_inline int enforce_ip_rule(__u32 src_ip, __u64 now_ns)
{
    struct ip_lpm_key key = {
        .prefixlen = 32,
        .ipv4 = src_ip,
    };
    __u8 *action = bpf_map_lookup_elem(&ip_rules, &key);
    if (!action) {
        return XDP_PASS;
    }

    remember_verdict(src_ip, now_ns, *action);
    return *action == RULE_DROP ? XDP_DROP : XDP_PASS;
}

static __always_inline int enforce_port_proto(__u16 dst_port, __u8 proto)
{
    struct port_rule_key key = {
        .port = dst_port,
        .proto = proto,
    };
    __u8 *action = bpf_map_lookup_elem(&port_proto_rules, &key);
    if (!action) {
        return XDP_PASS;
    }

    return *action == RULE_DROP ? XDP_DROP : XDP_PASS;
}

static __always_inline int enforce_rate_limit(__u32 src_ip, __u64 now_ns, __u32 rate_limit_pps)
{
    struct rate_limit_entry *entry = bpf_map_lookup_elem(&rate_limits, &src_ip);
    if (!entry) {
        struct rate_limit_entry initial = {
            .window_start_ns = now_ns,
            .packet_count = 1,
        };
        bpf_map_update_elem(&rate_limits, &src_ip, &initial, BPF_ANY);
        return XDP_PASS;
    }

    if (now_ns - entry->window_start_ns > RATE_LIMIT_NS) {
        entry->window_start_ns = now_ns;
        entry->packet_count = 1;
        return XDP_PASS;
    }

    entry->packet_count += 1;
    if (entry->packet_count > rate_limit_pps) {
        remember_verdict(src_ip, now_ns, RULE_DROP);
        return XDP_DROP;
    }

    return XDP_PASS;
}

static __always_inline __u32 flow_hash(__u32 src_ip, __u32 dst_ip, __u16 dst_port, __u8 proto)
{
    __u32 seed = src_ip;
    seed ^= dst_ip + 0x9e3779b9 + (seed << 6) + (seed >> 2);
    seed ^= ((__u32)dst_port << 16) | proto;
    return seed;
}

static __always_inline int redirect_backend(struct xdp_md *ctx, struct ethhdr *eth,
                                            __u32 backend_id)
{
    struct backend *backend = bpf_map_lookup_elem(&backends, &backend_id);
    if (!backend) {
        return XDP_ABORTED;
    }

    __builtin_memcpy(eth->h_dest, backend->mac, ETH_ALEN);
    return bpf_redirect_map(&tx_ports, backend->id, 0);
}

SEC("xdp")
int xdp_shieldlb(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip = NULL;
    struct ethhdr *eth = NULL;
    __u16 dst_port = 0;
    __u8 proto = 0;
    __u32 cfg_key = 0;
    struct config *cfg;
    __u64 now_ns;
    __u32 hash;
    __u32 slot_idx;
    struct maglev_slot *slot;

    if (parse_ipv4(data, data_end, &ip, &eth) < 0) {
        return XDP_PASS;
    }

    if (extract_l4(data_end, ip, &dst_port, &proto) < 0) {
        return XDP_PASS;
    }

    cfg = bpf_map_lookup_elem(&cfg_map, &cfg_key);
    if (!cfg) {
        return XDP_ABORTED;
    }

    now_ns = bpf_ktime_get_ns();

    if (cached_drop(ip->saddr, now_ns, cfg->verdict_window_ns)) {
        return XDP_DROP;
    }

    if (enforce_ip_rule(ip->saddr, now_ns) == XDP_DROP) {
        return XDP_DROP;
    }

    if (enforce_port_proto(dst_port, proto) == XDP_DROP) {
        return XDP_DROP;
    }

    if (enforce_rate_limit(ip->saddr, now_ns, cfg->rate_limit_pps) == XDP_DROP) {
        return XDP_DROP;
    }

    hash = flow_hash(ip->saddr, ip->daddr, dst_port, proto);
    slot_idx = hash % cfg->maglev_size;
    slot = bpf_map_lookup_elem(&maglev_table, &slot_idx);
    if (!slot) {
        return XDP_PASS;
    }

    return redirect_backend(ctx, eth, slot->backend_id);
}
