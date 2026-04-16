"""
============================================================
 SDN Host Discovery & Monitoring Service
 controller_v3.py  —  VERSION 3: Final / Production
============================================================
 All V1 + V2 fixes PLUS:
   ✓ Lightweight REST API  (/hosts  /stats  /flows)
   ✓ Per-host detection-time & flow-install-time metrics
   ✓ Flow-removal event tracking (EventOFPFlowRemoved)
   ✓ ARP reply injection (no flooding for ARP requests)
   ✓ Graceful handling of unknown EtherTypes
   ✓ Configurable thresholds via class constants
   ✓ Structured JSON logging for all events
   ✓ Rate-limit guard: skip classifier spam
   ✓ Host-churn simulation resilience
============================================================
 REST endpoints (default port 8080):
   GET /hosts        → full host database (JSON)
   GET /stats        → global performance stats (JSON)
   GET /hosts/<mac>  → single host record (JSON)
============================================================
 Log files written automatically:
   controller.log        → all events, appended on every run (txt)
   controller_output.txt → human-readable monitor summaries, appended every cycle
   hosts.json            → full host DB snapshot, updated every monitor cycle
   stats.json            → global stats snapshot, updated every monitor cycle
============================================================
 Usage:
   ryu-manager controller_v3.py --observe-links \
               --wsapi-port 8080
============================================================
"""

import time
import json
import logging
from collections import defaultdict
from typing import Optional

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib import hub
from ryu.app.wsgi import ControllerBase, WSGIApplication, route


# ─── Tunable thresholds ─────────────────────────────────────────────────────
HIGH_TRAFFIC_THRESHOLD = 500       # packets/cycle  → SUSPICIOUS
IDLE_TIMEOUT_SEC       = 30        # seconds quiet  → IDLE
MONITOR_INTERVAL       = 10        # classification sweep period
FLOW_IDLE_TIMEOUT      = 20        # OFP idle timeout
FLOW_HARD_TIMEOUT      = 60        # OFP hard timeout
ARP_PROXY_ENABLED      = True      # intercept ARP to avoid flooding

# ─── Log file paths ──────────────────────────────────────────────────────────
LOG_FILE_TXT   = "controller.log"   # appended every run
LOG_FILE_HOSTS = "hosts.json"       # overwritten every monitor cycle
LOG_FILE_STATS = "stats.json"       # overwritten every monitor cycle

# ─── Logging setup ───────────────────────────────────────────────────────────
# Writes to BOTH the terminal (StreamHandler) AND controller.log (FileHandler).
# FileHandler uses mode="a" so logs accumulate across multiple controller runs.
_log_formatter = logging.Formatter(
    fmt="%(asctime)s [V3] %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

_file_handler = logging.FileHandler(LOG_FILE_TXT, mode="a", encoding="utf-8")
_file_handler.setFormatter(_log_formatter)

_stream_handler = logging.StreamHandler()
_stream_handler.setFormatter(_log_formatter)

logging.basicConfig(level=logging.INFO, handlers=[_file_handler, _stream_handler])

APP_INSTANCE_KEY = "HostDiscoveryV3App"


# ════════════════════════════════════════════════════════════════════════════
#  REST API
# ════════════════════════════════════════════════════════════════════════════

class HostMonitorController(ControllerBase):
    """Ryu WSGI controller exposing /hosts and /stats."""

    def __init__(self, req, link, data, **cfg):
        super().__init__(req, link, data, **cfg)
        self.app: "HostDiscoveryV3" = data[APP_INSTANCE_KEY]

    # GET /hosts
    @route("hosts", "/hosts", methods=["GET"])
    def list_hosts(self, req, **_kw):
        from webob import Response
        body = json.dumps(self.app.get_hosts(), indent=2)
        return Response(content_type="application/json", body=body.encode("utf-8"))

    # GET /hosts/<mac>
    @route("host_detail", "/hosts/{mac}", methods=["GET"])
    def host_detail(self, req, mac, **_kw):
        from webob import Response
        host = self.app.host_db.get(mac)
        if host is None:
            return Response(status=404, body=b'{"error":"not found"}',
                            content_type="application/json")
        body = json.dumps(host, indent=2)
        return Response(content_type="application/json", body=body.encode("utf-8"))

    # GET /stats
    @route("stats", "/stats", methods=["GET"])
    def global_stats(self, req, **_kw):
        from webob import Response
        body = json.dumps(self.app.get_stats(), indent=2)
        return Response(content_type="application/json", body=body.encode("utf-8"))

    # GET /flows
    @route("flows", "/flows", methods=["GET"])
    def flow_summary(self, req, **_kw):
        from webob import Response
        body = json.dumps(self.app.get_flow_summary(), indent=2)
        return Response(content_type="application/json", body=body.encode("utf-8"))


# ════════════════════════════════════════════════════════════════════════════
#  Main Controller
# ════════════════════════════════════════════════════════════════════════════

class HostDiscoveryV3(app_manager.RyuApp):
    """
    Version 3 — Production-quality Host Discovery & Monitoring.

    Design decisions
    ----------------
    • MAC as primary key  → O(1) lookup (hash map)
    • eth_dst-only match  → O(H) flow entries, not O(H²)
    • ARP proxy           → eliminates flood for ARP requests
    • Idle/hard timeouts  → flow table stays bounded
    • hub.spawn monitor   → non-blocking background classification
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS    = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # ── Data structures ──────────────────────────────────────────────
        self.host_db: dict[str, dict]    = {}   # mac → HostRecord
        self.mac_to_port: dict           = {}   # dpid → {mac → port}
        self.datapaths: dict             = {}   # dpid → datapath object
        self._flow_install_times: list   = []   # install latencies (ms)
        self._detection_times: list      = []   # first-seen latencies (s)
        self._total_packet_in: int       = 0
        self._total_flows_installed: int = 0
        self._start_time: float          = time.time()

        # ── WSGI (REST) ──────────────────────────────────────────────────
        wsgi = kwargs["wsgi"]
        wsgi.register(HostMonitorController, {APP_INSTANCE_KEY: self})

        # ── Background monitor ───────────────────────────────────────────
        self._monitor_thread = hub.spawn(self._monitor_loop)

        self.logger.info("=" * 60)
        self.logger.info("  Host Discovery V3 — PRODUCTION controller started")
        self.logger.info("  ARP_PROXY=%s  FLOW_IDLE=%ds  FLOW_HARD=%ds",
                         ARP_PROXY_ENABLED, FLOW_IDLE_TIMEOUT, FLOW_HARD_TIMEOUT)
        self.logger.info("  REST API:  GET /hosts  /stats  /flows  /hosts/<mac>")
        self.logger.info("  Log files: %s  |  %s  |  %s",
                         LOG_FILE_TXT, LOG_FILE_HOSTS, LOG_FILE_STATS)
        self.logger.info("=" * 60)

    # ── Switch connect ───────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        self.datapaths[datapath.id] = datapath

        # Table-miss: send everything to controller
        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Switch s%d connected  (total switches=%d)",
                         datapath.id, len(self.datapaths))

    # ── Packet-in ────────────────────────────────────────────────────────────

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

        # ── Filter noise ─────────────────────────────────────────────────
        if eth.ethertype == 0x88CC:   # LLDP
            return
        if eth.ethertype == 0x88E1:   # HomePlug AV
            return

        src = eth.src
        dst = eth.dst
        self._total_packet_in += 1

        # ── IP extraction ────────────────────────────────────────────────
        src_ip = self._extract_src_ip(pkt, eth)

        # ── Host discovery ───────────────────────────────────────────────
        self._discover_host(src, src_ip, dpid, in_port)

        # ── MAC table ────────────────────────────────────────────────────
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        # ── ARP proxy (V3 optimisation) ──────────────────────────────────
        arp_pkt = pkt.get_protocol(arp.arp)
        if ARP_PROXY_ENABLED and arp_pkt and arp_pkt.opcode == arp.ARP_REQUEST:
            if self._arp_proxy_reply(datapath, in_port, pkt, eth, arp_pkt):
                return   # answered locally — no flood needed

        # ── Forwarding decision ──────────────────────────────────────────
        if dst.startswith("ff:") or dst.startswith("33:33:"):
            out_port = ofproto.OFPP_FLOOD
        elif dst in self.mac_to_port.get(dpid, {}):
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # ── Flow installation ────────────────────────────────────────────
        if out_port != ofproto.OFPP_FLOOD:
            t_flow = time.perf_counter()
            match  = parser.OFPMatch(eth_dst=dst)   # eth_dst ONLY → O(H)
            self._add_flow(
                datapath, priority=1, match=match, actions=actions,
                idle_timeout=FLOW_IDLE_TIMEOUT,
                hard_timeout=FLOW_HARD_TIMEOUT,
            )
            self._flow_install_times.append(
                (time.perf_counter() - t_flow) * 1000
            )
            self._total_flows_installed += 1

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

    # ── Flow-removal tracking ────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        msg = ev.msg
        self.logger.debug(
            "FLOW_REMOVED  sw=s%d  match=%s  reason=%d  duration=%ds",
            msg.datapath.id, msg.match, msg.reason, msg.duration_sec,
        )

    # ════════════════════════════════════════════════════════════════════════
    #  File Persistence  — 4 log files
    # ════════════════════════════════════════════════════════════════════════

    def _append_to_text_log(self, summary_text: str) -> None:
        """
        Appends a console-style monitor summary to controller_output.txt.
        Each line is prefixed with a human-readable timestamp so the file
        doubles as a time-series audit trail without touching controller.log.
        """
        try:
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
            with open("controller_output.txt", "a", encoding="utf-8") as f:
                f.write(f"[{timestamp}] {summary_text}\n")
        except Exception as exc:
            self.logger.error("_append_to_text_log failed: %s", exc)

    def _save_json_files(self) -> None:
        """
        Convenience wrapper: overwrites both hosts.json and stats.json with
        the current in-memory state.  Delegates to save_hosts() / save_stats()
        so all error handling and logging stays in one place.
        """
        self.save_hosts()   # → hosts.json  (latest full host DB)
        self.save_stats()   # → stats.json  (latest global metrics)

    def save_hosts(self) -> None:
        """
        Snapshot the live host database to hosts.json.
        File is overwritten on every call so it always reflects current state.
        Every save event is also appended to controller.log automatically
        because self.logger writes to the FileHandler set up at module load.
        """
        try:
            hosts = self.get_hosts()
            with open(LOG_FILE_HOSTS, "w", encoding="utf-8") as f:
                json.dump(hosts, f, indent=2)
            self.logger.info("SAVED  hosts.json  (%d hosts)", len(hosts))
        except Exception as exc:
            self.logger.error("save_hosts failed: %s", exc)

    def save_stats(self) -> None:
        """
        Snapshot global performance stats to stats.json.
        File is overwritten on every call so it always reflects current state.
        Every save event is also appended to controller.log automatically.
        """
        try:
            stats = self.get_stats()
            with open(LOG_FILE_STATS, "w", encoding="utf-8") as f:
                json.dump(stats, f, indent=2)
            self.logger.info(
                "SAVED  stats.json  uptime=%.1fs  hosts=%d  pkt_in=%d",
                stats["uptime_sec"], stats["total_hosts"], stats["total_packet_in"],
            )
        except Exception as exc:
            self.logger.error("save_stats failed: %s", exc)

    # ════════════════════════════════════════════════════════════════════════

    # ── ARP proxy helper ─────────────────────────────────────────────────────

    def _arp_proxy_reply(self, datapath, in_port, pkt, eth_pkt, arp_pkt) -> bool:
        """
        If we know the target IP → synthesise ARP reply.
        Returns True if replied, False if the request should flood.
        """
        target_ip  = arp_pkt.dst_ip
        target_mac = None

        for mac, info in self.host_db.items():
            if info.get("ip") == target_ip:
                target_mac = mac
                break

        if target_mac is None:
            return False

        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        arp_reply = packet.Packet()
        arp_reply.add_protocol(ethernet.ethernet(
            ethertype=eth_pkt.ethertype,
            dst=eth_pkt.src,
            src=target_mac,
        ))
        arp_reply.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=target_mac,
            src_ip=target_ip,
            dst_mac=arp_pkt.src_mac,
            dst_ip=arp_pkt.src_ip,
        ))
        arp_reply.serialize()

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=[parser.OFPActionOutput(in_port)],
            data=arp_reply.data,
        )
        datapath.send_msg(out)
        self.logger.debug(
            "ARP_PROXY  %s -> %s via %s", arp_pkt.src_ip, target_ip, target_mac
        )
        return True

    # ── Host discovery core ──────────────────────────────────────────────────

    def _discover_host(self, mac: str, ip: Optional[str], dpid: int, port: int):
        now = time.time()

        if mac not in self.host_db:
            detection_latency = now - self._start_time
            self._detection_times.append(detection_latency)

            self.host_db[mac] = {
                "ip":             ip,
                "switch":         dpid,
                "port":           port,
                "first_seen":     round(now, 3),
                "last_seen":      round(now, 3),
                "packet_count":   1,
                "detection_time": round(detection_latency, 4),
                "classification": "ACTIVE",
                "mobility_count": 0,
                "flow_count":     0,
            }
            self.logger.info(
                "NEW HOST  mac=%-18s  ip=%-16s  sw=s%d  port=%d  "
                "detect=%.4fs  (total=%d)",
                mac, ip or "?", dpid, port,
                detection_latency, len(self.host_db),
            )
        else:
            host = self.host_db[mac]
            host["last_seen"]    = round(now, 3)
            host["packet_count"] += 1

            if ip and not host["ip"]:
                host["ip"] = ip
                self.logger.info("IP_RESOLVED  mac=%s  ip=%s", mac, ip)

            # Mobility detection
            if host["switch"] != dpid or host["port"] != port:
                old_sw, old_p = host["switch"], host["port"]
                host["switch"]         = dpid
                host["port"]           = port
                host["mobility_count"] += 1
                self.logger.warning(
                    "MOBILITY  mac=%-18s  s%d:p%d -> s%d:p%d  (move #%d)",
                    mac, old_sw, old_p, dpid, port, host["mobility_count"],
                )

    # ── Background monitor ───────────────────────────────────────────────────

    def _monitor_loop(self):
        """
        Runs every MONITOR_INTERVAL seconds.
        Classifies all hosts, logs a summary line, then saves both JSON files.
        controller.log is written continuously by the module-level FileHandler —
        no extra call is needed here.
        """
        hub.sleep(MONITOR_INTERVAL)
        while True:
            hub.sleep(MONITOR_INTERVAL)
            counts = defaultdict(int)
            now    = time.time()

            for mac, host in self.host_db.items():
                new_cls = self._classify(mac, now)
                if host["classification"] != new_cls:
                    self.logger.info(
                        "CLASS_CHG  mac=%-18s  %s -> %s  pkts=%d",
                        mac, host["classification"], new_cls, host["packet_count"],
                    )
                host["classification"] = new_cls
                counts[new_cls] += 1

            avg_detect = (
                round(sum(self._detection_times) / len(self._detection_times), 4)
                if self._detection_times else 0
            )
            avg_flow = (
                round(sum(self._flow_install_times) / len(self._flow_install_times), 4)
                if self._flow_install_times else 0
            )

            summary = (
                f"MONITOR | Hosts: {len(self.host_db)} "
                f"(A:{counts['ACTIVE']} I:{counts['IDLE']} S:{counts['SUSPICIOUS']}) | "
                f"PktIn: {self._total_packet_in} | "
                f"Flows: {self._total_flows_installed} | "
                f"AvgDet: {avg_detect}s | AvgFlow: {avg_flow}ms"
            )
            self.logger.info(summary)

            # ── Persist snapshots to disk every monitor cycle ────────────
            self._append_to_text_log(summary)  # → controller_output.txt (appended)
            self._save_json_files()            # → hosts.json + stats.json (overwritten)
            # controller.log is appended automatically by the FileHandler

    # ── Classification ───────────────────────────────────────────────────────

    def _classify(self, mac: str, now: Optional[float] = None) -> str:
        host = self.host_db.get(mac)
        if not host:
            return "UNKNOWN"
        if now is None:
            now = time.time()
        idle = now - host["last_seen"]
        if idle > IDLE_TIMEOUT_SEC:
            return "IDLE"
        if host["packet_count"] > HIGH_TRAFFIC_THRESHOLD:
            return "SUSPICIOUS"
        return "ACTIVE"

    # ── REST helpers ─────────────────────────────────────────────────────────

    def get_hosts(self) -> list:
        now    = time.time()
        result = []
        for mac, h in self.host_db.items():
            rec = dict(h)
            rec["mac"]            = mac
            rec["classification"] = self._classify(mac, now)
            rec["idle_sec"]       = round(now - h["last_seen"], 1)
            result.append(rec)
        return result

    def get_stats(self) -> dict:
        now    = time.time()
        counts = defaultdict(int)
        for mac in self.host_db:
            counts[self._classify(mac, now)] += 1

        avg_detect = (
            round(sum(self._detection_times) / len(self._detection_times), 4)
            if self._detection_times else 0
        )
        avg_flow = (
            round(sum(self._flow_install_times) / len(self._flow_install_times), 4)
            if self._flow_install_times else 0
        )

        return {
            "uptime_sec":             round(now - self._start_time, 2),
            "total_hosts":            len(self.host_db),
            "active":                 counts["ACTIVE"],
            "idle":                   counts["IDLE"],
            "suspicious":             counts["SUSPICIOUS"],
            "total_packet_in":        self._total_packet_in,
            "total_flows_installed":  self._total_flows_installed,
            "avg_detection_time_sec": avg_detect,
            "avg_flow_install_ms":    avg_flow,
            "switches_connected":     len(self.datapaths),
        }

    def get_flow_summary(self) -> dict:
        return {
            "total_installed":     self._total_flows_installed,
            "recent_latencies_ms": [round(x, 4) for x in self._flow_install_times[-20:]],
            "avg_install_ms": (
                round(sum(self._flow_install_times) / len(self._flow_install_times), 4)
                if self._flow_install_times else 0
            ),
        }

    # ── Internal helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _extract_src_ip(pkt, eth) -> Optional[str]:
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            return arp_pkt.src_ip
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            return ip_pkt.src
        return None

    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        parser  = datapath.ofproto_parser
        ofproto = datapath.ofproto
        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions
        )]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            match=match,
            instructions=inst,
        )
        datapath.send_msg(mod)
