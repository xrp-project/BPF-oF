#!/usr/bin/env python3

import os
import re
import sys
import apt
import logging
import argparse
import tempfile
import platform

from glob import glob
from typing import List, Union
from git.repo import Repo
from contextlib import suppress
from multiprocessing import cpu_count
from yanniszark_common.cmdutils import run
from yanniszark_common.gitutils import validate_repo, clone_or_adopt
from yanniszark_common.netutils import download_to_file

log = logging.getLogger(__name__)


def ensure_remote(repo: Repo, remote_name: str, remote_url: str):
    if remote_name not in repo.remotes:
        log.info("Adding remote %s", remote_name)
        repo.create_remote(remote_name, remote_url)


def apt_list_installed() -> List[str]:
    cache = apt.Cache()
    return [pkg.name for pkg in cache if pkg.is_installed]


def apt_get_remove(packages: List[str]):
    cmd = ["sudo", "apt-get", "remove", "-y"] + packages
    run(cmd)


def apt_remove_matching(patterns: Union[str, List[str]]):
    if isinstance(patterns, str):
        patterns = [patterns]
    regexes = [re.compile(pattern) for pattern in patterns]
    packages = apt_list_installed()
    packages_to_remove = []
    for regex in regexes:
        for package in packages:
            if regex.search(package):
                packages_to_remove.append(package)
    apt_get_remove(packages_to_remove)


def search_grub_entry(search_str: str, grubcfg="/boot/grub/grub.cfg") -> str:
    for entry in parse_grub_entries(grubcfg):
        if search_str in entry:
            return entry
    raise Exception("Search string '%s' matches no grub entries!" % search_str)


def parse_grub_entries(grubcfg="/boot/grub/grub.cfg") -> List[str]:
    """Parse grub boot file and return installed kernels."""
    res = []
    with open(grubcfg, "r") as f:
        lines = f.read().splitlines()
    for line in lines:
        line = line.strip()
        if line.startswith("menuentry"):
            parts = line.strip().split("'")
            if len(parts) < 2:
                continue
            res.append(parts[1])
    return res


DEFAULT_ADDITIONAL_CONFIG = {
    # Needed for XRP
    "CONFIG_DEBUG_INFO": "y",
    "CONFIG_BPF_SYSCALL": "y",
    "CONFIG_DEBUG_INFO_BTF": "y",
    "CONFIG_UIO": "y",
    "CONFIG_UIO_PCI_GENERIC": "y",

    # BCC
    "CONFIG_IKHEADERS": "y",
    "CONFIG_NET_CLS_BPF": "y",
    "CONFIG_NET_ACT_BPF": "y",

    # Needed for Docker
    "CONFIG_VETH": "y",
    "CONFIG_IP_NF_TARGET_MASQUERADE": "y",
    "CONFIG_NETFILTER_XT_MATCH_IPVS": "y",
    "CONFIG_NETFILTER_XT_MARK": "y",

    # Write Model-Specific Registers on a x86 CPU
    # Useful for all kinds of stuff
    "CONFIG_X86_MSR": "y",
    "CONFIG_SCSI_ARCMSR": "y",

    # IPTables
    "CONFIG_NF_REJECT_IPV4": "y",
    "CONFIG_NFT_REJECT": "m",
    "CONFIG_NFT_REJECT_INET": "m",
    "CONFIG_NFT_REJECT_IPV4": "m",
    "CONFIG_IP_NF_TARGET_REJECT": "m",
    "CONFIG_NFT_REJECT_IPV6": "m",
    "CONFIG_NF_REJECT_IPV6": "y",
    "CONFIG_IP6_NF_TARGET_REJECT": "m",
    "CONFIG_NFT_BRIDGE_REJECT": "m",
    "CONFIG_IP_NF_IPTABLES": "m",
    "CONFIG_IP6_NF_IPTABLES": "m",

    # NVMEoF support
    "CONFIG_NVME_CORE": "m",
    "CONFIG_BLK_DEV_NVME": "m",
    "CONFIG_NVME_FABRICS": "m",
    "CONFIG_NVME_FC": "m",
    "CONFIG_NVME_TCP": "m",
    "CONFIG_NVME_RDMA": "m",
    "CONFIG_NVME_TARGET": "m",
    "CONFIG_NVME_TARGET_LOOP": "m",
    "CONFIG_NVME_TARGET_FC": "m",
    "CONFIG_NVME_TARGET_TCP": "m",
    "CONFIG_NVME_TARGET_RDMA": "m",
    "CONFIG_INFINIBAND": "y",
    "CONFIG_INFINIBAND_RDMAVT": "y",
    "CONFIG_INFINIBAND_USER_MEM": "y",
    "CONFIG_INFINIBAND_USER_ACCESS": "y",
    "CONFIG_INFINIBAND_USER_MAD": "y",
    "CONFIG_RDMA_RXE": "m",

    # Network Emulator
    # Useful to emulate bad network conditions (e.g., add delay and packet loss)
    "CONFIG_NET_SCH_NETEM": "y",

    # No kaslr (debugging)
    "CONFIG_RANDOMIZE_BASE": "n",

    # Account for time spent in IRQs
    "CONFIG_IRQ_TIME_ACCOUNTING": "y",

    # Weird error
    "CONFIG_FRAME_WARN": 2048,
    "CONFIG_WARN_STACK_SIZE": 2048,

    # No revocation keys
    "CONFIG_SYSTEM_REVOCATION_LIST": "n",
}


def kernel_build_deps():
    # Enable source
    run(["sudo", "sed", "-E", "-i", "s/^# deb-src /deb-src /",
         "/etc/apt/sources.list"])
    run(["sudo", "apt-get", "update"])
    # Install build deps
    with suppress(Exception):
        run(["sudo", "apt-get", "build-dep", "-y",
             "linux"])
        run(["sudo", "apt-get", "build-dep", "-y",
             "linux-image-%s" % platform.uname().release])
    run(["sudo", "apt-get", "install", "-y",
         "libncurses-dev",
         "flex",
         "bison",
         "openssl",
         "libssl-dev",
         "dkms",
         "libelf-dev",
         "libudev-dev",
         "libpci-dev",
         "libiberty-dev",
         "autoconf",
         "fakeroot",
         "bc",
         "ccache",
         "cpio"])
    # Install BTF dependency
    with tempfile.NamedTemporaryFile(prefix="dwarves-", suffix=".deb") as f:
        download_to_file("http://old-releases.ubuntu.com/ubuntu/pool/universe/d/dwarves-dfsg/dwarves_1.17-1_amd64.deb",
                         f.name, mode=0o777)
        run(["sudo", "dpkg", "-i", f.name])
    run(["sudo", "/usr/sbin/update-ccache-symlinks"])


def kernel_build_install(repo: Repo, enable_kasan=False,
                         enable_lock_debugging=False,
                         additional_config=DEFAULT_ADDITIONAL_CONFIG):

    # Cleaning up temporary files from previous run
    run(["make", "distclean"], cwd=repo.working_dir)
    files_to_delete = []
    files_to_delete.extend(
        glob(os.path.join(repo.working_dir, "..", "linux-*")))
    files_to_delete.extend(
        glob(os.path.join(repo.working_dir, "linux-*")))
    for f in files_to_delete:
        os.remove(f)

    # Build
    run('(yes "" || true) | make localmodconfig', shell=True,
        cwd=repo.working_dir)
    opt_kasan = "n"
    if enable_kasan:
        opt_kasan = "y"
    additional_config["CONFIG_KASAN"] = opt_kasan
    additional_config["CONFIG_KASAN_GENERIC"] = opt_kasan

    opt_lock_debugging = "n"
    if enable_lock_debugging:
        opt_lock_debugging = "y"
    additional_config["CONFIG_DEBUG_LOCK_ALLOC"] = opt_lock_debugging
    additional_config["CONFIG_DEBUG_SPINLOCK"] = opt_lock_debugging
    additional_config["CONFIG_DEBUG_SPINLOCK_SLEEP"] = opt_lock_debugging
    additional_config["CONFIG_PROVE_LOCKING"] = opt_lock_debugging
    additional_config["CONFIG_DEBUG_LOCKDEP"] = opt_lock_debugging

    for config_opt, action in additional_config.items():
        if action == "y":
            run(["./scripts/config", "-e", config_opt], cwd=repo.working_dir)
        elif action == "m":
            run(["./scripts/config", "-m", config_opt], cwd=repo.working_dir)
        elif action == "n":
            run(["./scripts/config", "-d", config_opt], cwd=repo.working_dir)
        elif isinstance(action, str):
            run(["./scripts/config", "--set-str", config_opt, action],
                cwd=repo.working_dir)
        else:
            run(["./scripts/config", "--set-val", config_opt, str(action)],
                cwd=repo.working_dir)
    run(["make", "olddefconfig"], cwd=repo.working_dir)

    env = os.environ.copy()
    env["LOCALVERSION"] = "-%s" % repo.head.commit.hexsha
    env["CC"] = "ccache gcc"
    run(["make", "deb-pkg", "-j", str(cpu_count())], env=env,
        cwd=repo.working_dir)

    # Install
    files_to_install = glob(
        os.path.join(repo.working_dir, "..", "linux-*.deb"))
    for f in files_to_install:
        run(["sudo", "dpkg", "-i", f])


def install_kernel_tools(repo: Repo):
    log.info("Installing kernel tools...")
    for tool_path in ["tools/bpf/bpftool", "tools/perf", "tools/lib/bpf"]:
        cwd = os.path.join(repo.working_dir, tool_path)
        run(["make", "-j", str(cpu_count())], cwd=cwd)
        run(["sudo", "make", "install"], cwd=cwd)


def parse_args():
    parser = argparse.ArgumentParser("Build and install kernel")
    parser.add_argument("-p", "--path", default="/mydata",
                        help="Where to place Linux kernel repo.")
    parser.add_argument("-kv", "--kernel-version", default="v5.12")
    parser.add_argument("--enable-kasan", action="store_true", default=False,
                        help="Enable kasan for memory sanitization.")
    parser.add_argument("--enable-lock-debugging", action="store_true",
                        default=False, help="Enable lock debugging.")
    parser.add_argument("--install-kernel-tools", action="store_true",
                        default=False,
                        help="Install kernel tools (e.g., bpftool, perf,"
                              " libbpf).")
    parser.add_argument("--force", action="store_true", default=False,
                        help="Build and install the kernel even if it's"
                             " detected to be already installed. Useful for"
                             " when we need to change config values.")
    parser.add_argument("--remove-previous-if-contains", default=None,
                        type=str,
                        help="Remove previous kernel if it contains the given"
                             " text in its release string.")
    parser.add_argument("--no-fetch", action="store_true", default=False,
                        help="Use the existing checkout as-is. Don't add the"
                             " upstream remote or fetch any remotes. Useful"
                             " for the shallow BPF-oF submodule checkout.")

    return parser.parse_args()


def main():
    logging.basicConfig(level=logging.INFO)
    args = parse_args()

    linux_repo_path = os.path.join(args.path, "linux/linux")
    os.makedirs(os.path.dirname(linux_repo_path), exist_ok=True)
    linux_url = "https://github.com/xrp-project/linux.git"
    linux_repo = clone_or_adopt(linux_url, linux_repo_path)
    if not args.no_fetch:
        upstream_linux_url = "https://github.com/torvalds/linux.git"
        ensure_remote(linux_repo, "upstream", upstream_linux_url)

        for remote in linux_repo.remotes:
            remote.fetch()

    log.info("Checking if kernel is already installed")
    validate_repo(linux_repo)
    linux_repo.git.checkout(args.kernel_version)

    if args.install_kernel_tools:
        # Check if desired kernel version is currently running
        if linux_repo.head.commit.hexsha not in platform.uname().release:
            raise RuntimeError("Kernel version '%s' is not currently running."
                               " Cannot install kernel tools."
                               % linux_repo.head.commit.hexsha)
        install_kernel_tools(linux_repo)
        return

    is_forced_reinstall = False
    for entry in parse_grub_entries():
        if linux_repo.head.commit.hexsha in entry:
            if args.force:
                log.info("Kernel version '%s' already installed, but force "
                         " mode is enabled. Re-installing..."
                         % args.kernel_version)
                is_forced_reinstall = True
                break
            log.info("Kernel version '%s' already installed..." %
                     args.kernel_version)
            log.info("Boot in new kernel on next reboot")
            grub_entry = search_grub_entry(linux_repo.head.commit.hexsha)
            run(["sudo", "grub-reboot",
                "Advanced options for Ubuntu>%s" % grub_entry])
            return

    log.info("Installing kernel build dependencies")
    kernel_build_deps()

    log.info("Building and installing kernel '%s'" % args.kernel_version)
    kernel_build_install(linux_repo, enable_kasan=args.enable_kasan,
                         enable_lock_debugging=args.enable_lock_debugging)

    if args.remove_previous_if_contains and args.remove_previous_if_contains in platform.uname().release:
        if is_forced_reinstall:
            log.info("Not removing previous kernel '%s' because it's the "
                     "same as the one we just installed." %
                     platform.uname().release)
        else:
            log.info("Removing previous kernel '%s'" % platform.uname().release)
            apt_remove_matching(platform.uname().release)

    log.info("Boot in new kernel on next reboot")
    grub_entry = search_grub_entry(linux_repo.head.commit.hexsha)
    run(["sudo", "grub-reboot",
         "Advanced options for Ubuntu>%s" % grub_entry])


if __name__ == "__main__":
    sys.exit(main())
