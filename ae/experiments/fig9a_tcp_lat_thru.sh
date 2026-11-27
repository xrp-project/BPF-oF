#!/bin/bash
# Figure 9a: uniform read throughput vs. P99 latency, NVMe-oF/TCP vs.
# BPF-oF/TCP, NAND SSD.
# Machines: nvmeof-bench profile, c6525-100g.
# Supervisor: --transport tcp
# 28 runs, about 2.5 hours.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_tcp_ssd_lat_thru.json"

# Indexes pinned, no data cache. Sample rate 1 is the NVMe-oF/TCP baseline,
# sample rate 0 is BPF-oF without cache sampling.
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type=uniform \
    --pin-indexes=True \
    --cache-size=0 \
    --sample-rate=0,1 \
    --threads-per-core="$THREAD_SWEEP"

# Indexes pinned, 5GB data cache
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type=uniform \
    --pin-indexes=True \
    --cache-size=5000000000 \
    --sample-rate=1,10 \
    --threads-per-core="$THREAD_SWEEP"
