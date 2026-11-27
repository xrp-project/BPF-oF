#!/usr/bin/env python3

import os
import sys
import logging

from pathlib import Path
from contextlib import suppress
from yanniszark_common.cmdutils import run
from yanniszark_common.installutils import RepoInstallerCLI

log = logging.getLogger(__name__)


def mkdir_p(path: str):
    Path(path).mkdir(parents=True, exist_ok=True)


class MyYCSBInstallerCLI(RepoInstallerCLI):
    def __init__(self):
        super().__init__("MyYCSB", "https://github.com/xrp-project/My-YCSB.git",
                         "/mydata/My-YCSB", "origin/feature-rocksdb")

    def do_install_deps(self, repo_path: str):
        run(["sudo", "apt-get", "install", "-y", "libyaml-cpp-dev"])

    def do_build(self, repo_path: str):
        build_path = os.path.join(repo_path, "build")
        mkdir_p(build_path)
        run(["cmake", ".."], cwd=build_path)
        with suppress(Exception):
            run(["make", "run_rocksdb"], cwd=build_path)

    def do_install(self, repo_path: str):
        pass


def main():
    cli = MyYCSBInstallerCLI()
    cli.install()


if __name__ == "__main__":
    sys.exit(main())
