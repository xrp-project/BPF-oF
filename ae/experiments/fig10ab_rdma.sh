#!/bin/bash
# Figure 10a and 10b: BPF-oF/RDMA side, NAND SSD, without and with data blocks
# cached. The baseline side comes from fig10ab_rdma_offload.sh.
# Machines: nvmeof-bench profile, r6525.
# Supervisor: --transport rdma --rdma-offload-machines
# 14 runs, about 1.5 hours.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_rdma_ssd_ycsb.json"

# Figure 10a: indexes pinned, no data cache
bench "$TEST" \
    --disk-type=nvmeof_rdma \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=0 \
    --sample-rate=0 \
    --threads-per-core=24

# Figure 10b: indexes pinned, 5GB data cache
bench "$TEST" \
    --disk-type=nvmeof_rdma \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=5000000000 \
    --sample-rate=100 \
    --threads-per-core=24
