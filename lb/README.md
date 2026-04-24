# XDPShieldLB

Starter implementation of the architecture described in `Panel1_Group16_ppt.pdf`:

- `eBPF/XDP` firewall in kernel space
- `Maglev` lookup table computed in user space
- backend health monitoring in Python

This is a teaching-oriented scaffold, not a drop-in production dataplane. It shows how the major pieces fit together and keeps the code organized so you can extend it for your lab setup.

## Layout

- `include/xdp_shieldlb.h`: shared constants and map value types
- `src/xdp_shieldlb_kern.c`: XDP firewall + load balancer program
- `src/xdp_shieldlb_user.c`: user-space controller for Maglev and map loading
- `scripts/health_monitor.py`: backend health watcher
- `scripts/load_xdp.sh`: helper to pin maps and attach the XDP program
- `Makefile`: basic build targets

## Pipeline

Packets follow the flow from the slides:

1. Ethernet/IP parsing
2. LRU verdict cache lookup
3. IP allow/block check
4. Port/protocol filtering
5. Per-IP rate limiting
6. Maglev backend selection
7. XDP redirect to selected backend interface

## Notes

- The XDP program assumes IPv4 for clarity.
- Backend redirection is modeled with `ifindex` values in a `DEVMAP`.
- For a real deployment you would usually add MAC rewriting, ARP/neighbor handling, and richer control-plane tooling.
- `libbpf` headers/libraries are expected on the build machine.

## Example

Build:

```sh
make
```

Attach the XDP program and pin its maps:

```sh
sudo ./scripts/load_xdp.sh eth0
```

Load a backend set and Maglev table:

```sh
./build/xdp_shieldlb_user --table-size 257 --backend 10.0.0.11,3 --backend 10.0.0.12,4
```

Run health monitoring:

```sh
python3 scripts/health_monitor.py --controller ./build/xdp_shieldlb_user --backend http://10.0.0.11:8080/health --backend http://10.0.0.12:8080/health
```

## Linux prerequisites

- Linux machine with XDP/eBPF support
- `clang`, `gcc`, `libbpf`, `bpftool`, `iproute2`
- a generated `vmlinux.h` for the target kernel, placed where the BPF source can include it

Example:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > src/vmlinux.h
```
