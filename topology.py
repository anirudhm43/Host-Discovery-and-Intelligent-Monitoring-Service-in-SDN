"""
============================================================
 SDN Host Discovery — topology.py
 Custom Mininet topology: small / medium / large
 Supports --stress flag for hardcore testing
============================================================
 Usage:
   sudo python3 topology.py --topo small
   sudo python3 topology.py --topo medium
   sudo python3 topology.py --topo large
   sudo python3 topology.py --topo large --stress
   sudo python3 topology.py --topo small --controller remote --ip 127.0.0.1
============================================================
"""

import argparse
import time
import sys
import os
import random

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.topo import Topo
from mininet.log import setLogLevel, info, error
from mininet.cli import CLI
from mininet.link import TCLink


# ════════════════════════════════════════════════════════════════════════════
#  Topology Definitions
# ════════════════════════════════════════════════════════════════════════════

class SingleSwitchTopo(Topo):
    """
    Single core switch with N hosts attached.
    Used for small topology (10 hosts).

        h1─┐
        h2─┤
        ...├─ s1
       h10─┘
    """

    def build(self, n_hosts: int = 10):
        switch = self.addSwitch("s1")
        for i in range(1, n_hosts + 1):
            host = self.addHost(
                f"h{i}",
                ip=f"10.0.0.{i}/24",
                mac=f"00:00:00:00:00:{i:02x}",
            )
            self.addLink(host, switch,
                         bw=100, delay="1ms", loss=0,
                         cls=TCLink)


class TreeTopo(Topo):
    """
    2-tier tree: 1 core switch + K edge switches, each with M hosts.
    Used for medium (2 switches × 25 hosts = 50) and
               large  (4 switches × 25 hosts = 100).

        h1─┐              h26─┐
        ...├─ s2 ─┐      ...  ├─ s3 ─┐
       h25─┘      ├─ s1 ─┤  h50─┘   └─ ...
                  │
                 (core)
    """

    def build(self, n_edge: int = 2, hosts_per_edge: int = 25):
        core = self.addSwitch("s1")
        host_id = 1

        for e in range(1, n_edge + 1):
            edge_sw = self.addSwitch(f"s{e + 1}")
            self.addLink(edge_sw, core, bw=1000, delay="2ms", cls=TCLink)

            for _ in range(hosts_per_edge):
                ip_last = host_id % 255 or 255
                host = self.addHost(
                    f"h{host_id}",
                    ip=f"10.0.{host_id // 256}.{ip_last}/16",
                    mac=f"00:00:00:{host_id // 65536:02x}:{(host_id // 256) % 256:02x}:{host_id % 256:02x}",
                )
                self.addLink(host, edge_sw, bw=100, delay="1ms", cls=TCLink)
                host_id += 1


# ════════════════════════════════════════════════════════════════════════════
#  Network Runner
# ════════════════════════════════════════════════════════════════════════════

TOPO_CONFIGS = {
    "small":  {"cls": SingleSwitchTopo, "kwargs": {"n_hosts": 10}},
    "medium": {"cls": TreeTopo,         "kwargs": {"n_edge": 2,  "hosts_per_edge": 25}},
    "large":  {"cls": TreeTopo,         "kwargs": {"n_edge": 4,  "hosts_per_edge": 25}},
}


def build_network(topo_name: str, controller_ip: str = "127.0.0.1",
                  controller_port: int = 6653) -> Mininet:
    cfg = TOPO_CONFIGS[topo_name]
    topo = cfg["cls"](**cfg["kwargs"])

    net = Mininet(
        topo=topo,
        controller=None,
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=False,
        autoStaticArp=False,
    )

    net.addController(
        "c0",
        controller=RemoteController,
        ip=controller_ip,
        port=controller_port,
    )
    return net


# ════════════════════════════════════════════════════════════════════════════
#  Stress Testing
# ════════════════════════════════════════════════════════════════════════════

def run_stress_test(net: Mininet):
    """
    Stress test suite:
      1. pingall         — discover all hosts, measure reachability
      2. iperf pairs     — throughput measurement (random pairs)
      3. rapid ping      — detect high-traffic / SUSPICIOUS classification
      4. mobility sim    — (manual) move a host conceptually via log inspection
    """
    hosts = net.hosts
    info("\n" + "=" * 60 + "\n")
    info("  STRESS TEST  — %d hosts\n" % len(hosts))
    info("=" * 60 + "\n\n")

    # ── 1. Connectivity ──────────────────────────────────────────────────
    info(">>> [1/4] pingall — baseline reachability\n")
    t0 = time.time()
    loss = net.pingAll(timeout=2)
    t1 = time.time()
    info(f"    pingall done in {t1-t0:.2f}s  packet_loss={loss:.1f}%\n\n")

    # ── 2. iperf throughput ──────────────────────────────────────────────
    info(">>> [2/4] iperf — throughput on 3 random pairs\n")
    pairs = _random_pairs(hosts, 3)
    for srv, cli in pairs:
        info(f"    {srv.name} ↔ {cli.name}\n")
        srv.cmd("iperf -s -u -t 5 &")
        time.sleep(0.3)
        result = cli.cmd(f"iperf -c {srv.IP()} -u -t 5 -b 50M 2>&1")
        bandwidth = _parse_iperf_bw(result)
        info(f"    → {bandwidth}\n")
        srv.cmd("kill %iperf 2>/dev/null")

    info("\n")

    # ── 3. High-traffic burst  ────────────────────────────────────────────
    info(">>> [3/4] High-traffic burst — flood h1 → h2 (triggers SUSPICIOUS?)\n")
    h1, h2 = hosts[0], hosts[1]
    h2.cmd("iperf -s -t 30 &")
    time.sleep(0.2)
    h1.cmd(f"iperf -c {h2.IP()} -t 15 -P 4 &")
    info("    Burst started (15 s, 4 parallel streams) — check controller logs\n\n")
    time.sleep(16)
    h2.cmd("kill %iperf 2>/dev/null")
    h1.cmd("kill %iperf 2>/dev/null")

    # ── 4. Latency measurement ────────────────────────────────────────────
    info(">>> [4/4] Latency measurement — ping h1 → all (10 pkts each)\n")
    latencies = []
    for h in hosts[1:6]:     # sample 5 hosts
        out = h1.cmd(f"ping -c 10 -q {h.IP()} 2>&1")
        lat = _parse_ping_rtt(out)
        if lat:
            latencies.append(lat)
            info(f"    {h1.name} → {h.name}  avg_rtt={lat:.2f} ms\n")

    if latencies:
        info(f"\n    Overall avg RTT: {sum(latencies)/len(latencies):.2f} ms\n")

    info("\n" + "=" * 60 + "\n")
    info("  STRESS TEST COMPLETE\n")
    info("=" * 60 + "\n\n")


def _random_pairs(hosts, n):
    shuffled = hosts[:]
    random.shuffle(shuffled)
    pairs = []
    for i in range(0, min(n * 2, len(shuffled) - 1), 2):
        pairs.append((shuffled[i], shuffled[i + 1]))
    return pairs


def _parse_iperf_bw(output: str) -> str:
    for line in output.splitlines():
        if "Mbits/sec" in line or "Gbits/sec" in line:
            parts = line.split()
            for i, p in enumerate(parts):
                if "bits/sec" in p and i > 0:
                    return f"{parts[i-1]} {p}"
    return "N/A"


def _parse_ping_rtt(output: str) -> float | None:
    for line in output.splitlines():
        if "rtt" in line and "avg" in line:
            # rtt min/avg/max/mdev = 0.123/0.456/0.789/0.012 ms
            try:
                stats = line.split("=")[1].strip().split("/")
                return float(stats[1])
            except Exception:
                pass
    return None


# ════════════════════════════════════════════════════════════════════════════
#  Entry Point
# ════════════════════════════════════════════════════════════════════════════

def parse_args():
    parser = argparse.ArgumentParser(
        description="SDN Host Discovery — Mininet topology runner"
    )
    parser.add_argument(
        "--topo",
        choices=["small", "medium", "large"],
        default="small",
        help="Topology size (default: small)",
    )
    parser.add_argument(
        "--controller", default="remote",
        help="Controller type: remote (default) or local"
    )
    parser.add_argument(
        "--ip", default="127.0.0.1",
        help="Controller IP (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=6653,
        help="Controller port (default: 6653)"
    )
    parser.add_argument(
        "--stress", action="store_true",
        help="Run stress test automatically instead of opening CLI"
    )
    return parser.parse_args()


def main():
    setLogLevel("info")
    args = parse_args()

    if os.geteuid() != 0:
        error("ERROR: Mininet requires root. Use: sudo python3 topology.py\n")
        sys.exit(1)

    info(f"\n>>> Building '{args.topo}' topology "
         f"(controller={args.ip}:{args.port})\n\n")

    net = build_network(args.topo, args.ip, args.port)
    net.start()

    # Wait for OVS to connect to controller
    info(">>> Waiting 3 s for controller handshake…\n")
    time.sleep(3)

    # Print host summary
    info("\n{'─'*50}\n")
    info(f"  Topology: {args.topo.upper()}  ({len(net.hosts)} hosts, "
         f"{len(net.switches)} switches)\n")
    for h in net.hosts:
        info(f"    {h.name:<6}  {h.IP():<16}  {h.MAC()}\n")
    info("{'─'*50}\n\n")

    if args.stress:
        run_stress_test(net)
        info(">>> Stress test done — opening CLI for inspection\n\n")
        CLI(net)
    else:
        info(">>> Normal mode — Mininet CLI ready\n")
        info("    Try: pingall | iperf h1 h2 | h1 ping h2 -c 5\n\n")
        CLI(net)

    net.stop()
    info("\n>>> Network stopped.\n")


if __name__ == "__main__":
    main()
