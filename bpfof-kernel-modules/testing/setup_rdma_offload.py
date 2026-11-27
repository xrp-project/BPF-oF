#!/usr/bin/env python3

import os
import re
import sys
import logging
import argparse
import platform

from yanniszark_common.cmdutils import run


log = logging.getLogger(__name__)

OFED_NAME = "MLNX_OFED_LINUX-5.6-2.0.9.0-ubuntu20.04-x86_64"
OFED_URL = ("https://content.mellanox.com/ofed/MLNX_OFED-5.6-2.0.9.0/%s.tgz"
            % OFED_NAME)
OFED_DIR = "/mydata/ofed"
GRUB_CFG = "/boot/grub/grub.cfg"
GRUB_DEFAULTS = "/etc/default/grub"


def parse_args():
    parser = argparse.ArgumentParser(
        "Set up the target for the NIC-offloaded NVMe-oF/RDMA baseline. MLNX"
        " OFED 5.6 supports only the stock Ubuntu 20.04 kernel, so the target"
        " runs that kernel for the baseline.")
    parser.add_argument("step",
                        choices=["stock-kernel", "install-ofed",
                                 "bpfof-kernel"],
                        help="stock-kernel: boot the stock Ubuntu kernel."
                             " install-ofed: install MLNX OFED with NVMe-oF"
                             " target offload on the running stock kernel."
                             " bpfof-kernel: remove MLNX OFED and boot the"
                             " BPF-oF kernel. Every step reboots the node.")
    return parser.parse_args()


def stock_kernel_entry() -> str:
    with open(GRUB_CFG, "r") as f:
        entries = re.findall(r"^\s*menuentry '([^']+)'", f.read(),
                             re.MULTILINE)
    stock = [e for e in entries
             if re.search(r"with Linux [\d.]+-\d+-generic$", e)]
    if not stock:
        raise RuntimeError("No stock Ubuntu kernel found in %s" % GRUB_CFG)
    return max(stock, key=lambda e: [int(n) for n in re.findall(r"\d+", e)])


def set_grub_default(value: str):
    with open(GRUB_DEFAULTS, "r") as f:
        lines = f.read().splitlines()
    default = 'GRUB_DEFAULT="%s"' % value
    lines = [default if line.startswith("GRUB_DEFAULT=") else line
             for line in lines]
    if default not in lines:
        lines.append(default)
    with open(GRUB_DEFAULTS, "w") as f:
        f.write("\n".join(lines) + "\n")
    run(["update-grub"])


def reboot():
    log.info("Rebooting. If the node doesn't come back within 10 minutes,"
             " power-cycle it from the CloudLab portal.")
    run(["systemctl", "reboot"])


def boot_stock_kernel():
    entry = stock_kernel_entry()
    log.info("Setting the default kernel to '%s'", entry)
    set_grub_default("Advanced options for Ubuntu>%s" % entry)
    reboot()


def install_ofed():
    release = platform.uname().release
    if not release.endswith("-generic"):
        raise RuntimeError("The running kernel '%s' is not the stock Ubuntu"
                           " kernel. Run the stock-kernel step first."
                           % release)
    os.makedirs(OFED_DIR, exist_ok=True)
    tarball = os.path.join(OFED_DIR, OFED_NAME + ".tgz")
    if not os.path.exists(tarball):
        log.info("Downloading %s", OFED_URL)
        run(["wget", "-q", "-O", tarball + ".partial", OFED_URL])
        os.rename(tarball + ".partial", tarball)
    run(["tar", "-xzf", tarball, "-C", OFED_DIR])
    run(["apt-get", "install", "-y", "linux-headers-%s" % release])
    log.info("Installing MLNX OFED")
    run([os.path.join(OFED_DIR, OFED_NAME, "mlnxofedinstall"),
         "--with-nvmf", "--without-fw-update", "--without-iser-dkms",
         "--without-isert-dkms", "--without-srp-dkms", "--force"])
    # Load the OFED NVMe modules instead of the stock ones at boot.
    run(["update-initramfs", "-u"])
    reboot()


def boot_bpfof_kernel():
    uninstall_script = "/usr/sbin/ofed_uninstall.sh"
    if os.path.exists(uninstall_script):
        log.info("Removing MLNX OFED")
        run([uninstall_script, "--force"])
        run(["update-initramfs", "-u", "-k", "all"])
    # The BPF-oF kernel is the newest installed kernel, which GRUB lists
    # first.
    log.info("Setting the default kernel to the BPF-oF kernel")
    set_grub_default("0")
    reboot()


def main():
    global log
    logging.basicConfig(level=logging.INFO)
    args = parse_args()
    if os.geteuid() != 0:
        raise RuntimeError("Run this script with sudo.")
    if args.step == "stock-kernel":
        boot_stock_kernel()
    elif args.step == "install-ofed":
        install_ofed()
    elif args.step == "bpfof-kernel":
        boot_bpfof_kernel()


if __name__ == "__main__":
    sys.exit(main())
