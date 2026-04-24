#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define ETH_P_IP 0x0800

/* Round-robin index */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} rr SEC(".maps");

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    /* Only TCP */
    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + sizeof(*ip);
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    /* Round-robin */
    __u32 key = 0;
    __u32 *idx = bpf_map_lookup_elem(&rr, &key);
    if (!idx)
        return XDP_PASS;

    __u32 i = (*idx) % 3;
    (*idx)++;

    /* Ports: 8001, 8002, 8003 */
    __u16 ports[3] = {8001, 8002, 8003};

    __u16 old_port = tcp->dest;
    __u16 new_port = bpf_htons(ports[i]);

    tcp->dest = new_port;

    /* Fix TCP checksum */
    bpf_l4_csum_replace(ctx,
        (__u64)&tcp->check - (__u64)data,
        old_port,
        new_port,
        sizeof(__u16));

    return XDP_PASS;
}