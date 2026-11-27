#!/usr/bin/env python3

import os
import sys
import logging

from yanniszark_common.cmdutils import run
from yanniszark_common.installutils import RepoInstallerCLI

log = logging.getLogger(__name__)


class RocksDBInstallerCLI(RepoInstallerCLI):
    def __init__(self):
        super().__init__("RocksDB", "https://github.com/facebook/rocksdb.git",
                         "/mydata/rocksdb", "v7.7.3")

    def do_install_deps(self, repo_path: str):
        run(["sudo", "apt-get", "install", "-y",
             "libgflags-dev", "libsnappy-dev", "zlib1g-dev", "libbz2-dev",
             "liblz4-dev", "libzstd-dev"])

    def do_build(self, repo_path: str):
        env = os.environ.copy()
        env["LIB_MODE"] = "shared"
        run(["make", "-j", str(os.cpu_count()), "release"],
            cwd=repo_path, env=env)

    def do_install(self, repo_path: str):
        # LIB_MODE=shared sudo make install
        env = os.environ.copy()
        env["LIB_MODE"] = "shared"
        run(["sudo", "make", "install"], cwd=repo_path, env=env)
        ebpf_dir = os.path.join(repo_path, "ebpf")
        if os.path.exists(ebpf_dir):
            run(["make", "all"], cwd=ebpf_dir)


def main():
    cli = RocksDBInstallerCLI()
    cli.install()


if __name__ == "__main__":
    sys.exit(main())
