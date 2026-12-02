#!/bin/bash
# Figure 10c and 10d: YCSB throughput without and with data blocks cached,
# NVMe-oF/TCP vs. BPF-oF/TCP, Optane SSD.
# Machines: optane-plus-client profile.
# Supervisor: --transport tcp
# 28 runs, about 2.5 hours.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_tcp_optane_ycsb.json"

# Figure 10c: indexes pinned, no data cache
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=0 \
    --sample-rate=0,1 \
    --threads-per-core=20

# Figure 10d: indexes pinned, 1GB data cache
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=1000000000 \
    --sample-rate=1,100 \
    --threads-per-core=20
