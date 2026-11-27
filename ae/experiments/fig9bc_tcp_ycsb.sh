#!/bin/bash
# Figure 9b and 9c: YCSB throughput without and with data blocks cached,
# NVMe-oF/TCP vs. BPF-oF/TCP, NAND SSD.
# Machines: nvmeof-bench profile, c6525-100g.
# Supervisor: --transport tcp
# 28 runs, about 2.5 hours.
# The two Twitter trace bars in Figure 9b/9c need the trace databases and
# configs, which are available from the authors on request.
source "$( dirname "${BASH_SOURCE[0]}" )/common.sh"

TEST="bpfof_tcp_ssd_ycsb.json"

# Figure 9b: indexes pinned, no data cache
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=0 \
    --sample-rate=0,1 \
    --threads-per-core=24

# Figure 9c: indexes pinned, 5GB data cache
bench "$TEST" \
    --disk-type=nvmeof_tcp \
    --use-bpfof=True \
    --bench-type="$WORKLOADS" \
    --pin-indexes=True \
    --cache-size=5000000000 \
    --sample-rate=1,100 \
    --threads-per-core=24
