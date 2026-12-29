# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie
"""FRR in a network namespace, from /opt/frr (container/frr.sh)."""

import json
import os
import subprocess
import time

ROOT = "/opt/frr"


def available():
    return os.access(f"{ROOT}/usr/lib/frr/bgpd", os.X_OK)


class Frr:
    """zebra, bgpd and bfdd of one namespace; its name is FRR's path space."""

    DAEMONS = ("zebra", "bgpd", "bfdd")

    def __init__(self, ns, config):
        self.ns, self.procs = ns, []
        for fs in ("proc", "sysfs"):
            at = f"{ROOT}/{'sys' if fs == 'sysfs' else fs}"
            os.makedirs(at, exist_ok=True)
            if not os.path.ismount(at):
                subprocess.run(["mount", "-t", fs, fs, at], check=True)
        if not os.path.ismount(f"{ROOT}/dev"):
            os.makedirs(f"{ROOT}/dev", exist_ok=True)
            subprocess.run(["mount", "--bind", "/dev", f"{ROOT}/dev"], check=True)
        self.run(
            "sh",
            "-c",
            f"rm -rf /etc/frr/{ns} /var/run/frr/{ns} /var/lib/frr/{ns} && "
            f"mkdir -p /etc/frr/{ns} /var/run/frr/{ns} /var/lib/frr/{ns} && "
            f"touch /etc/frr/{ns}/vtysh.conf && "
            f"chown -R frr:frr /etc/frr/{ns} /var/run/frr /var/lib/frr",
        )
        with open(f"{ROOT}/etc/frr/{ns}/frr.conf", "w") as f:
            f.write(config)
        self.log = open(f"{ROOT}/etc/frr/{ns}/log", "w")
        for d in self.DAEMONS:
            self.procs.append(
                subprocess.Popen(
                    self.argv(
                        f"/usr/lib/frr/{d}",
                        "-N",
                        ns,
                        "--log",
                        "stdout",
                        "-f",
                        f"/etc/frr/{ns}/frr.conf",
                    ),
                    stdin=subprocess.DEVNULL,
                    stdout=self.log,
                    stderr=self.log,
                )
            )
            # /var/run is a link to /run, which would leave the chroot
            sock = f"{ROOT}/run/frr/{ns}/{d}.vty"
            deadline = time.time() + 15
            while not os.path.exists(sock):
                if self.procs[-1].poll() is not None or time.time() > deadline:
                    self.stop()
                    raise RuntimeError(f"FRR {d} did not start:\n{self.read_log()}")
                time.sleep(0.1)

    def argv(self, *cmd):
        return ["ip", "netns", "exec", self.ns, "chroot", ROOT, *cmd]

    def run(self, *cmd):
        """A command of the FRR image, in the namespace."""
        r = subprocess.run(self.argv(*cmd), capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{cmd}: {r.stdout}{r.stderr}")
        return r.stdout

    def vty(self, *lines):
        args = [x for line in lines for x in ("-c", line)]
        out = self.run("vtysh", "-N", self.ns, *args)
        if "% " in out:
            raise RuntimeError(f"vtysh {lines}: {out}")
        return out

    def conf(self, *lines):
        return self.vty("configure terminal", *lines)

    def json(self, cmd):
        return json.loads(self.vty(cmd + " json"))

    def read_log(self):
        with open(f"{ROOT}/etc/frr/{self.ns}/log", errors="replace") as f:
            return f.read()

    def stop(self):
        for p in reversed(self.procs):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self.procs = []
        self.log.close()
