// xdp_drop_tcp.c
// eBPF XDP program to drop TCP packets to a configurable port (default 4040)

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>

char LICENSE[] SEC("license") = "GPL";

// Legacy map definition for non-BTF systems
struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
    __u32 map_flags;
};

/* Map to store configured port (single entry keyed by 0). Value is host-order u32. */
struct bpf_map_def SEC("maps") drop_port_map = {
    .type        = BPF_MAP_TYPE_ARRAY,
    .key_size    = sizeof(__u32),
    .value_size  = sizeof(__u32),
    .max_entries = 1,
    .map_flags   = 0,
};


/* XDP program */
SEC("xdp")
int xdp_prog(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Ethernet header
    struct ethhdr *eth = data;
    __u64 offset = sizeof(*eth);

    if (data + offset > data_end)
        return XDP_PASS;

    // Only handle IPv4
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    // IP header
    struct iphdr *ip = data + offset;
    if ((void *)ip + sizeof(*ip) > data_end)
        return XDP_PASS;

    // Only TCP
    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    // TCP header (IP header length can vary)
    __u32 ip_hdr_len = ip->ihl * 4;
    struct tcphdr *tcp = (void *)ip + ip_hdr_len;
    if ((void *)tcp + sizeof(*tcp) > data_end)
        return XDP_PASS;

    // Destination port (convert from network to host byte order)
    __u16 dst_port = bpf_ntohs(tcp->dest);

    // Look up configured port in map
    __u32 key = 0;
    __u32 *p_val = bpf_map_lookup_elem(&drop_port_map, &key);
    __u32 configured_port = 4040; // default

    if (p_val)
        configured_port = *p_val;

    // If this TCP packet is to the configured port, drop it
    if (dst_port == (__u16)configured_port) {
        return XDP_DROP;
    }

    // Otherwise let it pass
    return XDP_PASS;
}
