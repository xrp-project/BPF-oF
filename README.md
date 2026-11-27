# BPF-oF: Storage Function Pushdown Over the Network

This repository contains the source code and scripts to reproduce the RocksDB
results of the BPF-oF paper. Figure numbers in this README refer to the latest
version of the paper. The [arXiv](https://arxiv.org/abs/2312.06808) version
numbers its figures differently.

## Artifact Evaluation

The following experiments reproduce the RocksDB figures of the paper.

| Paper result | Script (`ae/experiments/`) | CloudLab machines | Supervisor flags | Time |
| - | - | - | - | - |
| Figure 3 | `fig3_local.sh` | `nvmeof-bench`, r6525 | `--transport local --rdma-offload-machines` | 45 min |
| Figure 3 | `fig3_tcp.sh` | `nvmeof-bench`, r6525 | `--transport tcp --rdma-offload-machines` | 40 min |
| Figure 3 | `fig3_rdma_offload.sh` | `nvmeof-bench`, r6525 + OFED | `--transport rdma --rdma-offload --rdma-offload-machines` | 45 min |
| Figure 9a | `fig9a_tcp_lat_thru.sh` | `nvmeof-bench`, c6525-100g | `--transport tcp` | 2.5 h |
| Figure 9b, 9c | `fig9bc_tcp_ycsb.sh` | `nvmeof-bench`, c6525-100g | `--transport tcp` | 2.5 h |
| Figure 10a, 10b | `fig10ab_rdma.sh` | `nvmeof-bench`, r6525 | `--transport rdma --rdma-offload-machines` | 1.5 h |
| Figure 10a, 10b | `fig10ab_rdma_offload.sh` | `nvmeof-bench`, r6525 + OFED | `--transport rdma --rdma-offload --rdma-offload-machines` | 1.5 h |
| Figure 10c, 10d | `fig10cd_optane.sh` | `optane-plus-client` | `--transport tcp` | 2.5 h |
| Figure 11 | `fig11_tcp_sampling.sh` | `nvmeof-bench`, c6525-100g | `--transport tcp` | 1.5 h |

Each script runs the benchmarks behind one figure and writes them to a results
file. `ae/plot.py` then plots the figures from the results files (see
[Step 5](#step-5-plot-the-results)). Times are approximate. Every run takes
about 5 minutes (30s warmup, 240s measurement, database reset).

Notes:

- **Dataset.** The RocksDB databases used in the paper are not publicly
  hosted. Please contact the authors to get them (see [Step 3](#step-3-install-the-dataset)).
- **Twitter traces.** The two Twitter trace bars of Figure 9b and 9c need
  separate trace databases and workload configs, which are also available from
  the authors on request. The scripts above run the YCSB and uniform workloads.

## Repository Layout

| Path | Contents |
| - | - |
| `linux/` | Linux 5.12 with BPF-oF changes (submodule) |
| `rocksdb/` | RocksDB with BPF-oF support (submodule) |
| `My-YCSB/` | YCSB benchmark driver with RocksDB support (submodule) |
| `bpfof-kernel-modules/` | Host and target metadata synchronization kernel modules |
| `bpfof-kernel-modules/testing/` | Machine setup and benchmark scripts |
| `provisioning/` | Ansible playbook that builds and installs everything |
| `ae/experiments/` | Artifact evaluation experiment scripts |
| `ae/plot.py` | Plots the figures from the experiment results |
| `cloudlab-profiles/` | CloudLab profiles for the experiments |
| `python/` | Python helper packages used by the scripts |

The submodules are pinned to the exact versions used for the paper:

| Submodule | Repository | Commit |
| - | - | - |
| `linux` | https://github.com/xrp-project/linux | `7f08debcb9e0b9bdd9bf7909d017971a945410b2` |
| `rocksdb` | https://github.com/xrp-project/rocksdb | `e6479ba5f4c540f18b1caf27e1d08199d31088be` |
| `My-YCSB` | https://github.com/xrp-project/My-YCSB | `802ba6bdb5572caef446eb39ef657a9c9882f6d1` |

To clone (the kernel submodule is a shallow clone):

```sh
git clone --recurse-submodules https://github.com/xrp-project/BPF-oF.git
```

## Step 1: Get Machines from CloudLab

Each experiment uses two machines: a host that runs RocksDB and a target that
holds the SSD.

| Configuration | CloudLab profile | Machines |
| - | - | - |
| TCP, NAND SSD | `nvmeof-bench` | 2x c6525-100g |
| RDMA, NAND SSD | `nvmeof-bench` | 2x r6525 |
| TCP, Optane SSD | `optane-plus-client` | flex0{1-4} (Optane) + c6525-100g |

1. Go to CloudLab, click on Experiments -> Create Experiment Profile and
   create the profiles `nvmeof-bench` and `optane-plus-client` from the files in
   `cloudlab-profiles/`. The profile names must match, since the scripts use
   them to find the nodes.

1. Create an experiment:
    - For TCP with NAND SSD, use the `nvmeof-bench` profile.
    - For RDMA with NAND SSD, use the `nvmeof-bench` profile and set the
      machine type to `r6525`.
    - For TCP with Optane SSD, use the `optane-plus-client` profile and set the
      ID of a free flex node.

1. Wait until CloudLab provisions the machines.

## Step 2: Provision the Machines

You need Ansible on your machine and an SSH agent with your CloudLab key. The
scripts use SSH agent forwarding for host to target connections.

```sh
eval "$(ssh-agent)"
ssh-add ~/.ssh/<your-cloudlab-key>

cp provisioning/inventory.example.ini provisioning/inventory.ini
# Edit provisioning/inventory.ini: your CloudLab username and the hostnames
# of both nodes.
ansible-playbook -i provisioning/inventory.ini provisioning/playbook.yml
```

The playbook clones this repository to `/mydata/BPF-oF` on both nodes, builds
and installs the BPF-oF kernel, reboots into it, and builds RocksDB and
My-YCSB. It takes about 1.5 hours.

### RDMA machines (r6525) only

RDMA needs the IOMMU disabled. On both nodes:

```sh
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="\(.*\)"/GRUB_CMDLINE_LINUX_DEFAULT="\1 iommu=off"/' /etc/default/grub
sudo update-grub
sudo reboot
```

The NIC-offloaded NVMe-oF/RDMA baseline (`fig3_rdma_offload.sh`,
`fig10ab_rdma_offload.sh`) offloads the NVMe-oF target to the target's
ConnectX-6 NIC, which needs the Mellanox OFED driver. OFED 5.6 supports only the
stock Ubuntu 20.04 kernel, so the target runs that kernel for these two scripts.
The host keeps running the BPF-oF kernel. With offload, the NIC serves I/O
requests without involving the target's CPU or kernel.

We suggest running these two scripts after the other r6525 experiments. On the
target:

```sh
cd /mydata/BPF-oF/bpfof-kernel-modules/testing
# Boot the stock kernel. The node reboots.
sudo python3 setup_rdma_offload.py stock-kernel
# Install MLNX OFED 5.6-2.0.9.0 with NVMe-oF target offload. The node reboots.
sudo python3 setup_rdma_offload.py install-ofed
```

To switch the target back to the BPF-oF kernel, which removes OFED:

```sh
sudo python3 setup_rdma_offload.py bpfof-kernel
```

## Step 3: Install the Dataset

The experiments use a RocksDB database that is not publicly hosted. Please
contact the authors to get it. Copy it to the target's data disk:

| Configuration | Target data disk |
| - | - |
| TCP, NAND SSD (c6525-100g) | `/dev/nvme1n1` |
| RDMA, NAND SSD (r6525) | `/dev/nvme0n1` |
| TCP, Optane SSD | `/dev/nvme0n1` |

Check with `lsblk` that the disk is the free NVMe SSD. Then, on the target:

```sh
DISK=/dev/nvme1n1
# Only needed the first time, if the disk has no filesystem.
sudo mkfs.ext4 $DISK
sudo mkdir -p /nvme
sudo mount $DISK /nvme
sudo chown $USER: /nvme
rsync -a <dataset>/rocksdb/ /nvme/rocksdb/
sudo umount /nvme
```

## Step 4: Run the Experiments

The experiments are driven from the host. Results are written to
`/mydata/bpfof_results` on the host (on the target for `fig3_local.sh`) and
the benchmark log to `/mydata/bench_rocksdb.log`. Each script skips the runs
that already exist in its results file, so an interrupted script can simply be
restarted.

### Option A: Supervisor

The supervisor runs on your machine. It reboots the nodes, sets up the target
and the host, runs the experiment script, and watches for kernel crashes. If a
node crashes, it reboots the nodes through the CloudLab portal, restores the
database and resumes. It logs in to the CloudLab portal with your credentials
through a headless Chrome, so you need Chrome installed.

```sh
pip3 install ./python/yanniszark_common ./python/cloudlab_client
export CLOUDLAB_USERNAME=<your-cloudlab-username>
export CLOUDLAB_PASSWORD=<your-cloudlab-password>

cd bpfof-kernel-modules/testing
python3 bench_rocksdb_supervisor.py \
    --cloudlab-experiment <experiment-name> \
    --transport tcp \
    --bench-script /mydata/BPF-oF/ae/experiments/fig9bc_tcp_ycsb.sh
```

Use the supervisor flags from the [table above](#artifact-evaluation) for each
script. The supervisor connects to the nodes with plain `ssh <hostname>`, so
set your CloudLab username for the CloudLab hosts in `~/.ssh/config`.

### Option B: Manually

Connect to the nodes with SSH agent forwarding (`ssh -A`). On the target,
create the working copy of the database once:

```sh
sudo mount <target-data-disk> /nvme
rsync -a --delete /nvme/rocksdb/ /nvme/rocksdb_temp/
sudo umount /nvme
```

Then set up the target and the host, in that order. Use `--transport tcp` or
`rdma`, add `--rdma-offload-machines` on r6525 and `--rdma-offload` for the
offload baseline, and use `--environment cloudlab-optane-plus-client` for
Optane:

```sh
cd /mydata/BPF-oF/bpfof-kernel-modules/testing
# On the target
python3 quick_start.py --mode target --transport tcp \
    --environment cloudlab-nvmeof-bench --use-hugepages True --application rocksdb
# On the host
python3 quick_start.py --mode host --transport tcp \
    --environment cloudlab-nvmeof-bench --use-hugepages True --application rocksdb
# On the host
/mydata/BPF-oF/ae/experiments/fig9bc_tcp_ycsb.sh
```

After a reboot, repeat the setup. For `fig3_local.sh`, only set up the target
with `--transport local` and run the script on the target.

## Step 5: Plot the Results

Copy the results of all experiments to one directory on your machine. The
results of `fig3_local.sh` are on the target, and all others are on the host.

```sh
mkdir -p results
scp '<host>:/mydata/bpfof_results/*.json' results/
scp '<target>:/mydata/bpfof_results/*.json' results/
```

Then plot the figures:

```sh
pip3 install matplotlib numpy
python3 ae/plot.py results --output-dir plots
```

`plot.py` writes one PDF per figure panel, from `plots/fig3a.pdf` to
`plots/fig11.pdf`, in the style of the paper's figures. It skips the figures
whose results are incomplete and names the script to run for them. Figures 9b
and 9c leave out the two Twitter trace bars. Absolute throughput depends on the
exact machines, so compare the speedup of BPF-oF over the baseline with the
paper's figures.

## Known Issues

- The disk names in `quick_start.py` and the supervisor are fixed per machine
  type (see Step 3). If `lsblk` shows a different layout, adjust them.
- Kernel crashes can happen under load. The supervisor recovers from them
  automatically. When running manually, reboot the nodes and repeat the setup.
- r6525 nodes sometimes hang on a reboot. If a node doesn't come back within
  10 minutes, power-cycle it from the CloudLab portal.
