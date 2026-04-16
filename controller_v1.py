"""
============================================================
 SDN Host Discovery & Monitoring Service
 controller_v1.py  —  VERSION 1: Baseline
============================================================
 Known issues (intentionally left in for comparison):
   • Floods for every unknown destination (O(n) traffic)
   • No IP extraction — only MAC-level discovery
   • No mobility detection
   • No classification or traffic thresholds
   • Flow match uses both in_port + eth_dst (n² entries risk)
   • No idle/hard timeouts on flow entries
============================================================
"""

import time
import logging

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4


# ─── Logging ────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [V1] %(levelname)s  %(message)s",
    datefmt="%H:%M:%S",
)


class HostDiscoveryV1(app_manager.RyuApp):
    """
    Version 1 – Baseline Learning Switch with basic host discovery.

    Data structures
    ---------------
    host_db   : {mac -> {ip, switch, port, first_seen, last_seen, packet_count}}
    mac_to_port: {dpid -> {mac -> port}}
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.host_db: dict = {}          # Central host database
        self.mac_to_port: dict = {}      # Per-switch MAC table
        self._start_time = time.time()
        self.logger.info("=" * 55)
        self.logger.info("  Host Discovery V1 — BASELINE controller started")
        self.logger.info("=" * 55)

    # ── Switch handshake ────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Install a table-miss entry so all packets go to the controller."""
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Switch s%d connected — table-miss installed", datapath.id)

    # ── Packet-in handler ───────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        in_port  = msg.match["in_port"]
        dpid     = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        # Drop LLDP
        if eth.ethertype == 0x88CC:
            return

        src = eth.src
        dst = eth.dst

        # ── V1 Host discovery (MAC only, no IP) ──────────────────────────
        self._discover_host_v1(src, dpid, in_port)

        # ── V1 MAC learning (simple dict) ────────────────────────────────
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            # V1 ISSUE: always floods for unknowns — generates O(n) traffic
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # V1 ISSUE: match uses in_port + eth_dst → can create n² flow entries
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            # V1 ISSUE: no timeouts — flow entries never expire
            self._add_flow(datapath, priority=1, match=match, actions=actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # ── Internal helpers ────────────────────────────────────────────────────

    def _discover_host_v1(self, mac: str, dpid: int, port: int):
        """Record a host. V1: no IP, no mobility check."""
        now = time.time()
        if mac not in self.host_db:
            detection_latency = now - self._start_time if len(self.host_db) == 0 else 0
            self.host_db[mac] = {
                "ip":           None,           # V1 does not extract IP
                "switch":       dpid,
                "port":         port,
                "first_seen":   now,
                "last_seen":    now,
                "packet_count": 1,
            }
            self.logger.info(
                "NEW HOST  mac=%-18s  sw=s%d  port=%d  (total=%d)",
                mac, dpid, port, len(self.host_db),
            )
        else:
            host = self.host_db[mac]
            host["last_seen"]    = now
            host["packet_count"] += 1
            # V1 ISSUE: no mobility detection — silently overwrites location

    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod  = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            match=match,
            instructions=inst,
        )
        datapath.send_msg(mod)

    # ── Diagnostic dump ─────────────────────────────────────────────────────

    def dump_hosts(self):
        """Print current host database to stdout."""
        print("\n{'='*55}")
        print(f"  V1 Host DB — {len(self.host_db)} hosts discovered")
        print("{'='*55}")
        for mac, info in self.host_db.items():
            print(
                f"  {mac:<18}  IP={str(info['ip']):<16}  "
                f"sw=s{info['switch']}  port={info['port']}  "
                f"pkts={info['packet_count']}"
            )
        print()
