#include "vmlinux.h"
#include<bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800


char LICENSE[] SEC("license") ="GPL";

struct pkt_state {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8  proto;
};

struct{
    __uint(type,BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries,1024);
    __type(key,struct ip_port_state_key);
    __type(value,u64);
} pkt_cnt SEC(".maps");

struct{
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,1024);
    __type(key,struct ip_proto_block_key);
    __type(value,u64);
} pkt_block SEC(".maps");



struct lpm_v4_key{
    __u32 prefixlen;
    __u32 ip;
};

struct{
    __uint(type,BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries,1024);
    __uint(map_flags,BPF_F_NO_PREALLOC);
    __type(key,struct lpm_v4_key);
    __type(value,u8);
} flaged_cidr SEC(".maps");

SEC("xdp")
int xdp_attach(struct xdp_md *ctx){
    void *data=(void *)(long)ctx->data;
    void *data_end=(void *)(long)ctx->data_end;
    struct ethhdr *eth =data;

    if((void *)(eth+1)>data_end)return XDP_PASS;
    if(eth->h_proto!=bpf_htons(ETH_P_IP))return XDP_PASS;

    struct iphdr *ip=data+sizeof(*eth);

    if((void * )(ip+1)>data_end)return XDP_PASS;
    
    struct pkt_state pkt={};
    pkt.src_ip=ip->saddr;
    pkt.dst_ip=ip->daddr;
    pkt.proto=ip->protocol;

    struct lpm_v4_key key={};
    
    key.prefixlen=32;
    key.ip=pkt.src_ip;

    u8 *val = bpf_map_lookup_elem(&flaged_cidr,&key);

    if(val){

    }

    return XDP_PASS;

}