#!/bin/bash
# Figure 11: YCSB throughput for different cache sampling rates, BPF-oF/TCP,
# NAND SSD, 5GB data cache.
# Machines: nvmeof-bench profile, c6525-100g.
# Supervisor: --transport tcp
# 28 runs, about 1.5 hours.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_tcp_ssd_sampling_experiment_24_threads.json"

bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=5000000000 \
    --sample-rate=1,10,100,1000 \
    --threads-per-core=24 \
    --runtime-seconds=120
