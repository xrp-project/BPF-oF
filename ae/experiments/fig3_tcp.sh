#!/bin/bash
# Figure 3: NVMe-oF/TCP baseline, NAND SSD, 1GB data cache.
# Machines: nvmeof-bench profile, r6525.
# Supervisor: --transport tcp --rdma-offload-machines
# 8 runs, about 40 minutes.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

# Figure 3b, and the uniform (100/0) bar of Figure 3a at 24 threads per core.
# Sample rate 1 sends every request through the normal read path.
bench rocksdb_ssd_nand_mot_tcp_sweep.json \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type=uniform \
    --pin-indexes=True \
    --cache-size=1000000000 \
    --sample-rate=1 \
    --threads-per-core="$THREAD_SWEEP"

# Figure 3a, 50/50 read/write bar. The paper's run used a 60s measurement
# window after a 10s warmup.
bench rocksdb_ssd_nand_mot_tcp_bars_5050.json \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type=uniform_read_write \
    --pin-indexes=True \
    --cache-size=1000000000 \
    --sample-rate=1 \
    --threads-per-core=24 \
    --runtime-seconds=60 \
    --warmup-runtime-seconds=10
