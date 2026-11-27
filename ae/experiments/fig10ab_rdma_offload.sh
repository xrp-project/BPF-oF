#!/bin/bash
# Figure 10a and 10b: NIC-offloaded NVMe-oF/RDMA baseline, NAND SSD, without
# and with data blocks cached.
# Machines: nvmeof-bench profile, r6525. The target runs the stock kernel with
# OFED (see setup_rdma_offload.py).
# Supervisor: --transport rdma --rdma-offload --rdma-offload-machines
# 14 runs, about 1.5 hours.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_rdma_offload_ssd_ycsb.json"

# Sample rate 1 sends every request through the normal read path.
bench "$TEST" \
    --disk-type=nvmeof_rdma \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=0,5000000000 \
    --sample-rate=1 \
    --threads-per-core=24
