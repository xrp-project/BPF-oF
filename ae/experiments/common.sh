# Shared settings for the artifact evaluation experiments. Sourced by every
# experiment script in this directory. Each script writes its results to
# RESULTS_DIR.
set -euo pipefail

AE_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
TESTING_DIR="$( cd "${AE_DIR}/../bpfof-kernel-modules/testing" && pwd )"
RESULTS_DIR="${RESULTS_DIR:-/mydata/bpfof_results}"
LOG_FILE="${LOG_FILE:-/mydata/bench_rocksdb.log}"

WORKLOADS="ycsb_a,ycsb_b,ycsb_c,ycsb_d,ycsb_f,uniform,uniform_read_write"
THREAD_SWEEP="1,2,4,8,16,24,32"

mkdir -p "$RESULTS_DIR"

# Usage: bench <results file name> <extra bench_rocksdb.py args...>
# Runs that already exist in the results file are skipped, so an interrupted
# script can simply be restarted.
bench() {
    local results_file="$1"
    shift
    python3 "${TESTING_DIR}"/bench_rocksdb.py \
        --results-file="${RESULTS_DIR}/${results_file}" \
        --cpu 3 \
        --db-path=/nvme/rocksdb \
        --bench-path=/mydata/My-YCSB/build/run_rocksdb \
        --config-dir=/mydata/My-YCSB/rocksdb/config \
        --temp-db-path=/nvme/rocksdb_temp \
        --reuse-results \
        --measure-version-mismatches=True \
        "$@" \
        >> "$LOG_FILE" \
        2>&1
}
