#!/bin/bash
# Figure 3: local disk baseline, NAND SSD, 1GB data cache.
# Machines: nvmeof-bench profile, r6525. Runs on the target node.
# Supervisor: --transport local --rdma-offload-machines
# 8 runs, about 45 minutes.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

# Figure 3b, and the uniform (100/0) bar of Figure 3a at 24 threads per core
bench rocksdb_ssd_nand_mot_local_sweep.json \
    --disk-type=local \
    --use-bpfof=False \
    --bench-type=uniform \
    --pin-indexes=True \
    --cache-size=1000000000 \
    --sample-rate=1 \
    --threads-per-core="$THREAD_SWEEP"

# Figure 3a, 50/50 read/write bar
bench rocksdb_ssd_nand_mot_local_bars.json \
    --disk-type=local \
    --use-bpfof=False \
    --bench-type=uniform_read_write \
    --pin-indexes=True \
    --cache-size=1000000000 \
    --sample-rate=1 \
    --threads-per-core=24
