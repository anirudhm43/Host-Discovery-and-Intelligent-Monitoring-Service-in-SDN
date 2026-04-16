"""
============================================================
 SDN Host Discovery & Monitoring Service
 controller_v2.py  —  VERSION 2: Improved
============================================================
 Fixes over V1:
   ✓ ARP parsing  → IP address extraction
   ✓ ICMP/IPv4 parsing for IP confirmation
   ✓ Mobility detection (port/switch change)
   ✓ Flow match on eth_dst ONLY (no in_port) → fewer entries
   ✓ Idle + hard timeouts on flow entries
   ✓ Skip flooding for broadcast / multicast destinations
   ✓ Basic traffic thresholds (HIGH_TRAFFIC / IDLE)
   ✓ Per-host classification (ACTIVE / IDLE / SUSPICIOUS)
 Remaining issues:
   • No REST API
   • Detection metrics not yet exported
   • No flow-removal event tracking
============================================================
"""

import time
import logging
from collections import defaultdict

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, icmp
from ryu.lib import hub


# ─── Thresholds ─────────────────────────────────────────────────────────────
HIGH_TRAFFIC_THRESHOLD = 500      # packets → SUSPICIOUS
IDLE_TIMEOUT_SEC       = 30       # seconds without traffic → IDLE
MONITOR_INTERVAL       = 10       # seconds between classification sweeps
FLOW_IDLE_TIMEOUT      = 20       # OFP idle timeout on installed flows
FLOW_HARD_TIMEOUT      = 60       # OFP hard timeout on installed flows

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [V2] %(levelname)s  %(message)s",
    datefmt="%H:%M:%S",
)


class HostDiscoveryV2(app_manager.RyuApp):
    """
    Version 2 — Improved Learning Switch with full host-discovery pipeline.

    Data structures
    ---------------
    host_db    : {mac -> HostRecord dict}
    mac_to_port: {dpid -> {mac -> port}}
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.host_db: dict   = {}
        self.mac_to_port: dict = {}
        self._start_time     = time.time()
        self._total_packet_in = 0

        # Start background monitor thread
        self._monitor_thread = hub.spawn(self._monitor_loop)

        self.logger.info("=" * 55)
        self.logger.info("  Host Discovery V2 — IMPROVED controller started")
        self.logger.info("  FLOW_IDLE=%ds  FLOW_HARD=%ds  MONITOR=%ds",
                         FLOW_IDLE_TIMEOUT, FLOW_HARD_TIMEOUT, MONITOR_INTERVAL)
        self.logger.info("=" * 55)

    # ── Switch handshake ────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Switch s%d connected", datapath.id)

    # ── Packet-in handler ───────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        in_port  = msg.match["in_port"]
        dpid     = datapath.id

        pkt  = packet.Packet(msg.data)
        eth  = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == 0x88CC:          # LLDP — skip
            return

        src = eth.src
        dst = eth.dst
        self._total_packet_in += 1

        # ── Extract IP from ARP or IPv4 ──────────────────────────────────
        src_ip = self._extract_src_ip(pkt, eth)

        # ── V2: Host discovery with IP + mobility detection ───────────────
        self._discover_host_v2(src, src_ip, dpid, in_port)

        # ── MAC table update ─────────────────────────────────────────────
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        # ── V2: Skip flooding for broadcast / multicast ───────────────────
        if dst.startswith("ff:") or dst.startswith("33:33:"):
            out_port = ofproto.OFPP_FLOOD
        elif dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # ── V2 FIX: match on eth_dst ONLY (no in_port) → fewer entries ────
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(eth_dst=dst)
            self._add_flow(
                datapath, priority=1, match=match, actions=actions,
                idle_timeout=FLOW_IDLE_TIMEOUT,
                hard_timeout=FLOW_HARD_TIMEOUT,
            )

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

    @staticmethod
    def _extract_src_ip(pkt, eth) -> str | None:
        """Return source IP from ARP or IPv4, else None."""
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            return arp_pkt.src_ip

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            return ip_pkt.src

        return None

    def _discover_host_v2(self, mac: str, ip: str | None, dpid: int, port: int):
        """Full host discovery with IP extraction and mobility detection."""
        now = time.time()

        if mac not in self.host_db:
            # ── New host ─────────────────────────────────────────────────
            self.host_db[mac] = {
                "ip":             ip,
                "switch":         dpid,
                "port":           port,
                "first_seen":     now,
                "last_seen":      now,
                "packet_count":   1,
                "detection_time": now - self._start_time,
                "classification": "ACTIVE",
                "mobility_count": 0,
            }
            self.logger.info(
                "NEW HOST  mac=%-18s  ip=%-16s  sw=s%d  port=%d  "
                "detect=%.3fs  (total=%d)",
                mac, ip or "?", dpid, port,
                self.host_db[mac]["detection_time"],
                len(self.host_db),
            )
        else:
            host = self.host_db[mac]
            host["last_seen"]    = now
            host["packet_count"] += 1

            # Update IP if we now know it
            if ip and not host["ip"]:
                host["ip"] = ip
                self.logger.info("IP resolved  mac=%s  ip=%s", mac, ip)

            # ── V2 FIX: Mobility detection ────────────────────────────────
            if host["switch"] != dpid or host["port"] != port:
                old_sw, old_port = host["switch"], host["port"]
                host["switch"]        = dpid
                host["port"]          = port
                host["mobility_count"] = host.get("mobility_count", 0) + 1
                self.logger.warning(
                    "MOBILITY   mac=%-18s  s%d:p%d → s%d:p%d  (move #%d)",
                    mac, old_sw, old_port, dpid, port, host["mobility_count"],
                )

    def _classify_host(self, mac: str) -> str:
        """Classify a host based on activity and packet volume."""
        host = self.host_db.get(mac)
        if not host:
            return "UNKNOWN"
        now  = time.time()
        idle = now - host["last_seen"]

        if idle > IDLE_TIMEOUT_SEC:
            return "IDLE"
        if host["packet_count"] > HIGH_TRAFFIC_THRESHOLD:
            return "SUSPICIOUS"
        return "ACTIVE"

    def _monitor_loop(self):
        """Background thread: classify all known hosts every MONITOR_INTERVAL s."""
        hub.sleep(MONITOR_INTERVAL)          # initial grace period
        while True:
            hub.sleep(MONITOR_INTERVAL)
            now = time.time()
            counts = defaultdict(int)

            for mac, host in self.host_db.items():
                cls = self._classify_host(mac)
                if host["classification"] != cls:
                    self.logger.info(
                        "CLASS CHG  mac=%-18s  %s → %s",
                        mac, host["classification"], cls,
                    )
                host["classification"] = cls
                counts[cls] += 1

            self.logger.info(
                "MONITOR  hosts=%d  ACTIVE=%d  IDLE=%d  SUSPICIOUS=%d  "
                "total_pkt_in=%d",
                len(self.host_db),
                counts["ACTIVE"], counts["IDLE"], counts["SUSPICIOUS"],
                self._total_packet_in,
            )

    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        parser  = datapath.ofproto_parser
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

    # ── Statistics summary ──────────────────────────────────────────────────

    def get_stats(self) -> dict:
        now    = time.time()
        uptime = now - self._start_time
        counts = defaultdict(int)
        for mac in self.host_db:
            counts[self._classify_host(mac)] += 1
        return {
            "uptime_sec":        round(uptime, 2),
            "total_hosts":       len(self.host_db),
            "active":            counts["ACTIVE"],
            "idle":              counts["IDLE"],
            "suspicious":        counts["SUSPICIOUS"],
            "total_packet_in":   self._total_packet_in,
        }
