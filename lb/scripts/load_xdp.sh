#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <iface>" >&2
  exit 1
fi

IFACE="$1"
OBJ="build/xdp_shieldlb_kern.o"
PIN_DIR="/sys/fs/bpf/xdp_shieldlb"
SECTION="xdp"

if [[ ! -f "$OBJ" ]]; then
  echo "missing $OBJ; run make first" >&2
  exit 1
fi

sudo mkdir -p "$PIN_DIR"
sudo bpftool prog loadall "$OBJ" "$PIN_DIR" pinmaps "$PIN_DIR"
sudo ip link set dev "$IFACE" xdp pinned "$PIN_DIR/xdp_shieldlb"

echo "attached $SECTION to $IFACE"
echo "maps pinned under $PIN_DIR"
