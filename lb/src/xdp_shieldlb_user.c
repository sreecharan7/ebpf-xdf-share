#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../include/xdp_shieldlb_user.h"

struct backend_spec {
    char ip_text[32];
    __u32 ipv4;
    __u32 ifindex;
};

struct app_state {
    struct backend_spec backends[MAX_BACKENDS];
    size_t backend_count;
    __u32 table_size;
    __u32 rate_limit_pps;
};

static int bump_memlock(void)
{
    struct rlimit r        return XDP_DROP;
lim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    return setrlimit(RLIMIT_MEMLOCK, &rlim);
}

static __u32 simple_hash(const char *text)
{
    __u32 hash = 2166136261u;
    while (*text) {
        hash ^= (unsigned char)*text++;
        hash *= 16777619u;
    }
    return hash;
}

static void maglev_build(const struct backend_spec *backends, size_t count,
                         __u32 table_size, __u32 *lookup)
{
    __u32 *next = calloc(count, sizeof(*next));
    __u32 *offset = calloc(count, sizeof(*offset));
    __u32 *skip = calloc(count, sizeof(*skip));
    bool *filled = calloc(table_size, sizeof(*filled));
    size_t done = 0;

    for (size_t i = 0; i < count; ++i) {
        offset[i] = simple_hash(backends[i].ip_text) % table_size;
        skip[i] = (simple_hash(backends[i].ip_text) % (table_size - 1)) + 1;
    }

    while (done < table_size) {
        for (size_t i = 0; i < count && done < table_size; ++i) {
            for (;;) {
                __u32 candidate = (offset[i] + next[i] * skip[i]) % table_size;
                next[i]++;
                if (filled[candidate]) {
                    continue;
                }
                lookup[candidate] = (__u32)i;
                filled[candidate] = true;
                done++;
                break;
            }
        }
    }

    free(next);
    free(offset);
    free(skip);
    free(filled);
}

static int parse_backend(const char *arg, struct backend_spec *backend)
{
    char *sep = strchr(arg, ',');
    struct in_addr addr;

    if (!sep) {
        fprintf(stderr, "backend must look like ip,ifindex: %s\n", arg);
        return -1;
    }

    memset(backend, 0, sizeof(*backend));
    snprintf(backend->ip_text, sizeof(backend->ip_text), "%.*s", (int)(sep - arg), arg);
    if (inet_pton(AF_INET, backend->ip_text, &addr) != 1) {
        fprintf(stderr, "invalid backend ip: %s\n", backend->ip_text);
        return -1;
    }

    backend->ipv4 = addr.s_addr;
    backend->ifindex = (__u32)strtoul(sep + 1, NULL, 10);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--table-size N] [--rate-limit N] --backend ip,ifindex [...]\n",
            prog);
}

static int load_maps(struct app_state *state)
{
    int cfg_fd = bpf_obj_get("/sys/fs/bpf/xdp_shieldlb_cfg_map");
    int maglev_fd = bpf_obj_get("/sys/fs/bpf/xdp_shieldlb_maglev_table");
    int backend_fd = bpf_obj_get("/sys/fs/bpf/xdp_shieldlb_backends");
    int tx_ports_fd = bpf_obj_get("/sys/fs/bpf/xdp_shieldlb_tx_ports");
    struct config cfg = {
        .maglev_size = state->table_size,
        .rate_limit_pps = state->rate_limit_pps,
        .verdict_window_ns = VERDICT_WINDOW_NS,
    };
    __u32 cfg_key = 0;
    __u32 lookup[MAGLEV_TABLE_SIZE] = {0};

    if (cfg_fd < 0 || maglev_fd < 0 || backend_fd < 0 || tx_ports_fd < 0) {
        fprintf(stderr, "expected pinned maps under /sys/fs/bpf\n");
        return -1;
    }

    if (state->table_size > MAGLEV_TABLE_SIZE) {
        fprintf(stderr, "table size exceeds compiled maximum %u\n", MAGLEV_TABLE_SIZE);
        return -1;
    }

    maglev_build(state->backends, state->backend_count, state->table_size, lookup);

    if (bpf_map_update_elem(cfg_fd, &cfg_key, &cfg, BPF_ANY) != 0) {
        perror("update cfg");
        return -1;
    }

    for (size_t i = 0; i < state->backend_count; ++i) {
        __u32 key = (__u32)i;
        __u32 ifindex = state->backends[i].ifindex;
        struct backend backend = {
            .id = key,
            .ifindex = ifindex,
            .ipv4 = state->backends[i].ipv4,
        };

        if (bpf_map_update_elem(backend_fd, &key, &backend, BPF_ANY) != 0) {
            perror("update backend");
            return -1;
        }

        if (bpf_map_update_elem(tx_ports_fd, &key, &ifindex, BPF_ANY) != 0) {
            perror("update tx_ports");
            return -1;
        }
    }

    for (__u32 i = 0; i < state->table_size; ++i) {
        struct maglev_slot slot = {
            .backend_id = lookup[i],
        };
        if (bpf_map_update_elem(maglev_fd, &i, &slot, BPF_ANY) != 0) {
            perror("update maglev slot");
            return -1;
        }
    }

    close(cfg_fd);
    close(maglev_fd);
    close(backend_fd);
    close(tx_ports_fd);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"backend", required_argument, NULL, 'b'},
        {"table-size", required_argument, NULL, 't'},
        {"rate-limit", required_argument, NULL, 'r'},
        {0, 0, 0, 0},
    };
    struct app_state state = {
        .table_size = MAGLEV_TABLE_SIZE,
        .rate_limit_pps = RATE_LIMIT_PACKETS,
    };
    int opt;

    while ((opt = getopt_long(argc, argv, "b:t:r:", options, NULL)) != -1) {
        switch (opt) {
        case 'b':
            if (state.backend_count >= MAX_BACKENDS) {
                fprintf(stderr, "too many backends\n");
                return 1;
            }
            if (parse_backend(optarg, &state.backends[state.backend_count]) != 0) {
                return 1;
            }
            state.backend_count++;
            break;
        case 't':
            state.table_size = (__u32)strtoul(optarg, NULL, 10);
            break;
        case 'r':
            state.rate_limit_pps = (__u32)strtoul(optarg, NULL, 10);
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (state.backend_count == 0) {
        usage(argv[0]);
        return 1;
    }

    if (bump_memlock() != 0) {
        perror("setrlimit");
        return 1;
    }

    if (load_maps(&state) != 0) {
        return 1;
    }

    printf("Loaded %zu backends into Maglev table (%u slots)\n",
           state.backend_count, state.table_size);
    return 0;
}
