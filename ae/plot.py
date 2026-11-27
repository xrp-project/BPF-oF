#!/usr/bin/env python3

import os
import sys
import json
import logging
import argparse

import numpy as np
import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt


log = logging.getLogger(__name__)

SYSNAME = "BPF-oF"
GB = 1000000000

WORKLOADS = ["uniform", "uniform_read_write", "ycsb_a", "ycsb_b", "ycsb_c",
             "ycsb_d", "ycsb_f"]
WORKLOAD_LABELS = {
    "uniform": "Unif.\n(100/0)",
    "uniform_read_write": "Unif.\n(50/50)",
    "ycsb_a": "YCSB\nA",
    "ycsb_b": "YCSB\nB",
    "ycsb_c": "YCSB\nC",
    "ycsb_d": "YCSB\nD",
    "ycsb_f": "YCSB\nF",
}

# The experiment script that writes each results file.
RESULTS_SCRIPTS = {
    "rocksdb_ssd_nand_mot_local_sweep.json": "fig3_local.sh",
    "rocksdb_ssd_nand_mot_local_bars.json": "fig3_local.sh",
    "rocksdb_ssd_nand_mot_rdma_offload_sweep.json": "fig3_rdma_offload.sh",
    "rocksdb_ssd_nand_mot_rdma_offload_bars.json": "fig3_rdma_offload.sh",
    "rocksdb_ssd_nand_mot_tcp_sweep.json": "fig3_tcp.sh",
    "rocksdb_ssd_nand_mot_tcp_bars_5050.json": "fig3_tcp.sh",
    "bpfof_tcp_ssd_lat_thru.json": "fig9a_tcp_lat_thru.sh",
    "bpfof_tcp_ssd_ycsb.json": "fig9bc_tcp_ycsb.sh",
    "bpfof_rdma_ssd_ycsb.json": "fig10ab_rdma.sh",
    "bpfof_rdma_offload_ssd_ycsb.json": "fig10ab_rdma_offload.sh",
    "bpfof_tcp_optane_ycsb.json": "fig10cd_optane.sh",
    "bpfof_tcp_ssd_sampling_experiment_24_threads.json":
        "fig11_tcp_sampling.sh",
}


class MissingResults(Exception):
    pass


def parse_args():
    parser = argparse.ArgumentParser(
        description="Plot the RocksDB figures of the paper from the results"
                    " files that the scripts in ae/experiments write. Figures"
                    " whose results are missing are skipped.")
    parser.add_argument("results_dir",
                        help="Directory with the results files of the host"
                             " and the target.")
    parser.add_argument("--output-dir", default="plots",
                        help="Directory to write the figures to.")
    parser.add_argument("--format", default="pdf", choices=["pdf", "png"],
                        help="Output file format.")
    return parser.parse_args()


class Results:
    def __init__(self, results_dir: str):
        self.results_dir = results_dir
        self.files = {}

    def load(self, filename: str):
        if filename not in self.files:
            path = os.path.join(self.results_dir, filename)
            if not os.path.exists(path):
                raise MissingResults("%s not found, run %s"
                                     % (filename, RESULTS_SCRIPTS[filename]))
            with open(path, "r") as f:
                self.files[filename] = json.load(f)
        return self.files[filename]

    def select(self, filename: str, config_match: dict) -> list:
        """Return the runs whose config contains all of config_match."""
        return [r for r in self.load(filename)
                if config_match.items() <= r["config"].items()]

    def value(self, filename: str, config_match: dict, field: str):
        runs = self.select(filename, config_match)
        if not runs:
            raise MissingResults("%s has no run with %s, run %s"
                                 % (filename, config_match,
                                    RESULTS_SCRIPTS[filename]))
        if len(runs) > 1:
            log.warning("%s has %d runs with %s, using the last one",
                        filename, len(runs), config_match)
        return runs[-1]["results"][field]

    def curve(self, filename: str, config_match: dict):
        """Return the throughput (Kop/s) and P99 latency (us) of the runs
        matching config_match, in order of concurrency."""
        runs = sorted(self.select(filename, config_match),
                      key=lambda r: r["config"]["threads_per_core"])
        if not runs:
            raise MissingResults("%s has no run with %s, run %s"
                                 % (filename, config_match,
                                    RESULTS_SCRIPTS[filename]))
        x = [r["results"]["throughput_avg"] / 1000 for r in runs]
        y = [r["results"]["latency_p99"] / 1000 for r in runs]
        return x, y


def plot_bars(output: str, names: list, values: list, groups: list,
              colors: list, ylimit: float, bar_width=1.5, fontsize=13,
              label_fontsize=24, legend_fontsize=12, legend_loc="best",
              measurement_fontsize=12.5, measurement_offset=3000,
              measurement_rotation=90, measurement_x_offset=0.07,
              hide_y_ticks=False):
    offsets = bar_width * (np.arange(len(values)) - (len(values) - 1) / 2)
    xticks = np.arange(0, 4 * len(groups), step=4)
    for i in range(len(values)):
        plt.bar(xticks + offsets[i], values[i], width=bar_width,
                label=names[i], color=colors[i])
        for x, y in zip(xticks + offsets[i], values[i]):
            # Bars taller than the y axis show their value inside the bar.
            if y > ylimit:
                y_text, color = ylimit / 2, "white"
            else:
                y_text, color = y + measurement_offset, colors[i]
            plt.text(x + measurement_x_offset, y_text, "%dK" % (y / 1000),
                     ha="center", rotation=measurement_rotation,
                     fontsize=measurement_fontsize, color=color,
                     weight="bold")
    plt.xticks(xticks, groups, fontsize=fontsize)
    plt.ylabel("Total Throughput (req/sec)", fontsize=label_fontsize)
    plt.ylim(0, ylimit)
    if hide_y_ticks:
        plt.tick_params(axis="y", which="both", labelleft=False)
    plt.yticks(fontsize=fontsize)
    plt.legend(fontsize=legend_fontsize, loc=legend_loc)
    plt.tight_layout()
    plt.savefig(output, bbox_inches="tight", metadata={"creationDate": None})


def plot_lat_thru(output: str, curves: list, yscale_factor=1, fontsize=24,
                  measurement_fontsize=16, legend_fontsize=12,
                  tick_fontsize=16, legend_loc="best",
                  annotate_min_latency=True, min_annotation_threshold=150,
                  ytick_step=None):
    """Plot P99 latency vs. throughput. Each curve is a dict with the keys
    x, y, name, color and linestyle."""
    for c in curves:
        plt.plot(c["x"], c["y"], label=c["name"], marker="x",
                 linestyle=c["linestyle"], color=c["color"])
    if annotate_min_latency:
        # Mark the minimum latency of each curve, skipping values close to
        # one already marked.
        marked = []
        for min_latency in sorted(int(min(c["y"])) for c in curves):
            if marked and min_latency - marked[-1] <= min_annotation_threshold:
                continue
            marked.append(min_latency)
        _, xmax = plt.xlim()
        for min_latency in marked:
            plt.axhline(y=min_latency, color="gray", linestyle="dotted")
            plt.annotate(str(min_latency), (0.87 * xmax, min_latency),
                         fontsize=measurement_fontsize)
    plt.xlabel("Throughput (Kop/s)", fontsize=fontsize)
    plt.ylabel("P99 Latency (us)", fontsize=fontsize)
    plt.yscale("function",
               functions=(lambda x: x ** (1 / yscale_factor),
                          lambda x: x ** yscale_factor))
    plt.xlim(0)
    plt.ylim(0)
    if ytick_step is not None:
        _, ymax = plt.ylim()
        plt.yticks(range(0, int(ymax) + 1, ytick_step), fontsize=tick_fontsize)
    else:
        ticks = [t for t in plt.yticks()[0] if t > 1000]
        plt.yticks(sorted(set(ticks) | {100, 500, 1000}),
                   fontsize=tick_fontsize)
    plt.xticks(fontsize=tick_fontsize)
    plt.tight_layout()
    plt.legend(loc=legend_loc, fontsize=legend_fontsize)
    plt.savefig(output, bbox_inches="tight", metadata={"creationDate": None})


def series_name(transport: str, sample_rate: int, cache_size: int) -> str:
    if sample_rate == 1:
        name = "NVMe-oF/%s" % transport
    else:
        name = "%s/%s" % (SYSNAME, transport)
    if cache_size == 0:
        return name + ", Index Cached"
    return name + ", Index + Data Cached"


def ycsb_bars(results: Results, output: str, series: list, transport: str,
              threads_per_core: int, cache_size: int, **kwargs):
    """Plot YCSB throughput bars. Each series is a (results file, sample
    rate) pair."""
    names, values = [], []
    for filename, sample_rate in series:
        names.append(series_name(transport, sample_rate, cache_size))
        values.append([
            results.value(filename,
                          {"bench_type": w, "cpus": 3,
                           "threads_per_core": threads_per_core,
                           "cache_size": cache_size,
                           "sample_rate": sample_rate, "pin_indexes": True},
                          "throughput_avg")
            for w in WORKLOADS])
    plot_bars(output, names, values, [WORKLOAD_LABELS[w] for w in WORKLOADS],
              ["salmon", "maroon"], **kwargs)


def fig3a(results: Results, output: str):
    # The uniform (100/0) bars come from the Figure 3b sweeps.
    series = [
        ("Local Disk", "local", "rocksdb_ssd_nand_mot_local_sweep.json",
         "rocksdb_ssd_nand_mot_local_bars.json"),
        ("NVMe-oF/RDMA", "nvmeof_rdma",
         "rocksdb_ssd_nand_mot_rdma_offload_sweep.json",
         "rocksdb_ssd_nand_mot_rdma_offload_bars.json"),
        ("NVMe-oF/TCP", "nvmeof_tcp", "rocksdb_ssd_nand_mot_tcp_sweep.json",
         "rocksdb_ssd_nand_mot_tcp_bars_5050.json"),
    ]
    values = []
    for _, disk_type, sweep_file, bars_file in series:
        values.append([
            results.value(filename,
                          {"bench_type": bench_type, "disk_type": disk_type,
                           "cpus": 3, "threads_per_core": 24,
                           "cache_size": GB, "sample_rate": 1},
                          "throughput_avg")
            for filename, bench_type in [(sweep_file, "uniform"),
                                         (bars_file, "uniform_read_write")]])
    plot_bars(output, [s[0] for s in series], values,
              ["Unif. (100/0)", "Unif. (50/50)"],
              ["tomato", "mediumseagreen", "skyblue"], ylimit=220000,
              bar_width=1.2, fontsize=22, label_fontsize=22,
              legend_fontsize=22, legend_loc="upper left",
              measurement_fontsize=24, measurement_offset=1000,
              measurement_rotation=0, measurement_x_offset=0,
              hide_y_ticks=True)


def fig3b(results: Results, output: str):
    series = [
        ("Local Disk", "tomato", "rocksdb_ssd_nand_mot_local_sweep.json"),
        ("NVMe-oF/RDMA", "mediumseagreen",
         "rocksdb_ssd_nand_mot_rdma_offload_sweep.json"),
        ("NVMe-oF/TCP", "skyblue", "rocksdb_ssd_nand_mot_tcp_sweep.json"),
    ]
    curves = []
    for name, color, filename in series:
        x, y = results.curve(filename,
                             {"bench_type": "uniform", "cpus": 3,
                              "cache_size": GB, "sample_rate": 1,
                              "pin_indexes": True})
        curves.append({"x": x, "y": y, "name": name, "color": color,
                       "linestyle": "solid"})
    curves.sort(key=lambda c: c["x"][-1])
    plot_lat_thru(output, curves, fontsize=24, measurement_fontsize=16,
                  legend_fontsize=18, tick_fontsize=20,
                  legend_loc="upper left", annotate_min_latency=False,
                  ytick_step=1000)


def fig9a(results: Results, output: str):
    curves = []
    for sample_rate, color in [(1, "red"), (0, "blue"), (10, "blue")]:
        for cache_size, linestyle in [(0, "solid"), (5 * GB, "dashed")]:
            match = {"bench_type": "uniform", "cpus": 3,
                     "cache_size": cache_size, "sample_rate": sample_rate,
                     "pin_indexes": True}
            if not results.select("bpfof_tcp_ssd_lat_thru.json", match):
                continue
            x, y = results.curve("bpfof_tcp_ssd_lat_thru.json", match)
            curves.append({"x": x, "y": y, "color": color,
                           "linestyle": linestyle,
                           "name": series_name("TCP", sample_rate,
                                               cache_size)})
    if len(curves) != 4:
        raise MissingResults("bpfof_tcp_ssd_lat_thru.json is incomplete, run"
                             " %s" % RESULTS_SCRIPTS[
                                 "bpfof_tcp_ssd_lat_thru.json"])
    plot_lat_thru(output, curves, yscale_factor=2.4, legend_fontsize=12)


def fig9b(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_tcp_ssd_ycsb.json", 1), ("bpfof_tcp_ssd_ycsb.json", 0)],
              "TCP", threads_per_core=24, cache_size=0, ylimit=180000,
              fontsize=10.5, label_fontsize=22, measurement_offset=4000,
              legend_loc="upper left")


def fig9c(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_tcp_ssd_ycsb.json", 1),
               ("bpfof_tcp_ssd_ycsb.json", 100)],
              "TCP", threads_per_core=24, cache_size=5 * GB, ylimit=150000,
              fontsize=10.5, label_fontsize=22, measurement_offset=2000,
              legend_loc="upper left")


def fig10a(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_rdma_offload_ssd_ycsb.json", 1),
               ("bpfof_rdma_ssd_ycsb.json", 0)],
              "RDMA", threads_per_core=24, cache_size=0, ylimit=325000,
              measurement_offset=4500, legend_loc="upper left")


def fig10b(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_rdma_offload_ssd_ycsb.json", 1),
               ("bpfof_rdma_ssd_ycsb.json", 100)],
              "RDMA", threads_per_core=24, cache_size=5 * GB, ylimit=300000,
              measurement_offset=3500, legend_loc="upper left")


def fig10c(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_tcp_optane_ycsb.json", 1),
               ("bpfof_tcp_optane_ycsb.json", 0)],
              "TCP", threads_per_core=20, cache_size=0, ylimit=190000,
              measurement_fontsize=14, legend_fontsize=14,
              legend_loc="upper left")


def fig10d(results: Results, output: str):
    ycsb_bars(results, output,
              [("bpfof_tcp_optane_ycsb.json", 1),
               ("bpfof_tcp_optane_ycsb.json", 100)],
              "TCP", threads_per_core=20, cache_size=5 * GB, ylimit=200000,
              measurement_fontsize=14, legend_fontsize=14)


def fig11(results: Results, output: str):
    filename = "bpfof_tcp_ssd_sampling_experiment_24_threads.json"
    names, values = [], []
    for sample_rate in [1, 10, 100, 1000]:
        if sample_rate == 1:
            names.append("100% Sampling (Baseline)")
        else:
            names.append("%s%% Sampling" % (100 / sample_rate))
        values.append([
            results.value(filename,
                          {"bench_type": w, "cpus": 3, "threads_per_core": 24,
                           "cache_size": 5 * GB, "sample_rate": sample_rate},
                          "throughput_avg")
            for w in WORKLOADS])
    plot_bars(output, names, values, [WORKLOAD_LABELS[w] for w in WORKLOADS],
              ["darkolivegreen", "darkorange", "darkviolet", "darkblue"],
              ylimit=475000, bar_width=0.75, fontsize=13, label_fontsize=20,
              legend_fontsize=14, measurement_fontsize=10,
              measurement_offset=4000)


FIGURES = [
    ("Figure 3a", "fig3a", fig3a),
    ("Figure 3b", "fig3b", fig3b),
    ("Figure 9a", "fig9a", fig9a),
    ("Figure 9b", "fig9b", fig9b),
    ("Figure 9c", "fig9c", fig9c),
    ("Figure 10a", "fig10a", fig10a),
    ("Figure 10b", "fig10b", fig10b),
    ("Figure 10c", "fig10c", fig10c),
    ("Figure 10d", "fig10d", fig10d),
    ("Figure 11", "fig11", fig11),
]


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    args = parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    results = Results(args.results_dir)
    for title, name, plot in FIGURES:
        output = os.path.join(args.output_dir, "%s.%s" % (name, args.format))
        try:
            plot(results, output)
            log.info("%s: %s", title, output)
        except MissingResults as e:
            log.info("%s: skipped, %s", title, e)
        finally:
            plt.close("all")


if __name__ == "__main__":
    sys.exit(main())
