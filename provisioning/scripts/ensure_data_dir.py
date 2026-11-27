#!/usr/bin/env python3

import os
import sys
import json
import logging
import pathlib
import argparse

from typing import List
from yanniszark_common.cmdutils import run
from subprocess import check_output, CalledProcessError

log = logging.getLogger(__name__)


def find_last_partition_of_root_device():
    lsblk = check_output(["lsblk", "--json", "-o", "NAME,TYPE,MOUNTPOINT"],
                         encoding="utf-8")
    lsblk = json.loads(lsblk)
    # Looks like this:
    # {
    #    "blockdevices": [
    #       {"name":"nvme0n1", "mountpoint":null, "size":1600321314816,
    #          "children": [
    #             {"name":"nvme0n1p1", "mountpoint":"/", "size":17179869184},
    #             {"name":"nvme0n1p2", "mountpoint":null, "size":3221225472},
    #             {"name":"nvme0n1p3", "mountpoint":"[SWAP]", "size":3221225472},
    #             {"name":"nvme0n1p4", "mountpoint":null, "size":1576697946112}
    #          ]
    #       },
    #       {"name":"nvme1n1", "mountpoint":null, "size":1600321314816}
    #    ]
    # }
    root_dev = None
    for dev in lsblk["blockdevices"]:
        if dev["mountpoint"] == "/":
            root_dev = dev
            break
        for child in dev.get("children", []):
            if child["mountpoint"] == "/":
                root_dev = dev
                break
    if not root_dev:
        raise RuntimeError("Could not find root device.")
    return os.path.join("/dev", root_dev["children"][-1]["name"])


def parse_fstab(path="/etc/fstab") -> List[List[str]]:
    res = []
    with open(path, "r") as f:
        lines = f.read().splitlines()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            res.append([line])
            continue
        res.append(line.split())
    return res


def dump_fstab(fstab: List[List[str]], path="/etc/fstab"):
    fstab_str = ""
    for line in fstab:
        fstab_str = fstab_str + " ".join(line) + "\n"
    fstab_str = fstab_str + "\n"
    with open(path, "w") as f:
        f.write(fstab_str)


def format_ext4_disk(disk):
    run(["sudo", "mkfs.ext4", disk])


def blkid(path):
    blkdev_details = {}
    try:
        blkid_res = check_output(["sudo", "blkid", "-p", "--output", "export",
                                  path], encoding="utf-8")
    except CalledProcessError as e:
        # A return code of 2 means that blkid couldn't get any info on the
        # device.
        if e.returncode == 2:
            blkid_res = ""
    for line in blkid_res.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("=", 1)
        blkdev_details[parts[0]] = parts[1]
    return blkdev_details


def parse_args():
    usage = "Script to create the user data dir and mount an extra disk to it."
    parser = argparse.ArgumentParser(usage)
    parser.add_argument("--disk", default="/dev/sda4",
                        help="Which disk to use.")
    parser.add_argument("--data-dir", default="/mydata",
                        help="Path to data directory.")
    parser.add_argument("--autodetect-disk", action="store_true",
                        default=False,
                        help="Automatically detect the last partition of the"
                             " root device.")

    return parser.parse_args()


def main():
    global log
    logging.basicConfig(level=logging.INFO)
    args = parse_args()

    # Ensure data dir exists
    data_dir = args.data_dir
    log.info("Using data dir: %s" % data_dir)
    pathlib.Path.mkdir(pathlib.Path(data_dir), parents=True, exist_ok=True)
    # if os.listdir(data_dir):
    #     raise ValueError("Data dir '%s' is not empty!" % data_dir)

    # Check if data disk already has a filesystem
    disk = args.disk
    if args.autodetect_disk:
        log.info("Autodetecting disk...")
        disk = find_last_partition_of_root_device()
    log.info("Using disk: %s" % disk)

    disk_details = blkid(disk)
    if disk_details.get("USAGE") != "filesystem":
        format_ext4_disk(disk)
        disk_details = blkid(disk)
    fs_uuid = disk_details["UUID"]

    # Ensure fstab has the desired entry
    desired_fstab_entry = ["UUID=%s" % fs_uuid, data_dir, "ext4", "defaults",
                           "0", "0"]
    fstab = parse_fstab()
    final_fstab = []
    for line in fstab:
        if line[0] == desired_fstab_entry[0]:
            continue
        final_fstab.append(line)
    final_fstab.append(desired_fstab_entry)
    if final_fstab != fstab:
        dump_fstab(final_fstab)

    # Ensure disk is mounted
    run(["sudo", "mount", "-a", data_dir])


if __name__ == "__main__":
    sys.exit(main())
