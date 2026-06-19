import logging
import threading
from scapy.all import sniff, rdpcap
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS
from scapy.layers.l2 import ARP

logger = logging.getLogger("netsentry.sniffer")

class ParsedPacket:
    """Standardized representation of a network packet for intrusion detection analysis."""
    def __init__(self, timestamp, raw_pkt):
        self.timestamp = timestamp
        self.length = len(raw_pkt)
        self.protocol = "OTHER"
        self.src_ip = None
        self.dst_ip = None
        self.src_port = None
        self.dst_port = None
        self.src_mac = None
        self.dst_mac = None
        
        # TCP specific
        self.tcp_flags = None
        
        # DNS specific
        self.dns_query = None
        self.dns_type = None
        
        # ARP specific
        self.arp_op = None
        self.arp_psrc = None
        self.arp_pdst = None
        self.arp_hwsrc = None
        self.arp_hwdst = None
        
        # HTTP payload preview
        self.http_host = None
        self.http_uri = None
        
        self._parse(raw_pkt)

    def _parse(self, pkt):
        # Extract MAC addresses if Ethernet layer exists
        if pkt.haslayer(scapy.Ether):
            self.src_mac = pkt[scapy.Ether].src
            self.dst_mac = pkt[scapy.Ether].dst

        # Parse ARP
        if pkt.haslayer(ARP):
            self.protocol = "ARP"
            arp = pkt[ARP]
            self.arp_op = arp.op # 1 for request, 2 for reply
            self.arp_psrc = arp.psrc
            self.arp_pdst = arp.pdst
            self.arp_hwsrc = arp.hwsrc
            self.arp_hwdst = arp.hwdst
            self.src_ip = arp.psrc
            self.dst_ip = arp.pdst
            return

        # Parse IP
        if pkt.haslayer(IP):
            ip = pkt[IP]
            self.src_ip = ip.src
            self.dst_ip = ip.dst
            self.protocol = "IP"

            # Parse TCP
            if pkt.haslayer(TCP):
                self.protocol = "TCP"
                tcp = pkt[TCP]
                self.src_port = tcp.sport
                self.dst_port = tcp.dport
                self.tcp_flags = tcp.underlayer.sprintf('%TCP.flags%') if hasattr(tcp, 'underlayer') else ""
                # Also try to get flags directly
                flags = []
                if tcp.flags & 0x01: flags.append("F") # FIN
                if tcp.flags & 0x02: flags.append("S") # SYN
                if tcp.flags & 0x04: flags.append("R") # RST
                if tcp.flags & 0x08: flags.append("P") # PSH
                if tcp.flags & 0x10: flags.append("A") # ACK
                if tcp.flags & 0x20: flags.append("U") # URG
                self.tcp_flags = "".join(flags)

                # Crude HTTP parsing on common ports
                if self.dst_port in [80, 8080] or self.src_port in [80, 8080]:
                    try:
                        payload = bytes(tcp.payload)
                        if payload.startswith(b"GET") or payload.startswith(b"POST"):
                            self.protocol = "HTTP"
                            lines = payload.split(b"\r\n")
                            if lines:
                                req_line = lines[0].decode('utf-8', errors='ignore').split()
                                if len(req_line) > 1:
                                    self.http_uri = req_line[1]
                                for line in lines[1:]:
                                    if line.lower().startswith(b"host:"):
                                        self.http_host = line.split(b":", 1)[1].strip().decode('utf-8', errors='ignore')
                                        break
                    except Exception:
                        pass

            # Parse UDP
            elif pkt.haslayer(UDP):
                self.protocol = "UDP"
                udp = pkt[UDP]
                self.src_port = udp.sport
                self.dst_port = udp.dport

                # Parse DNS over UDP
                if pkt.haslayer(DNS):
                    self.protocol = "DNS"
                    dns = pkt[DNS]
                    if dns.qd and dns.qr == 0: # Query
                        try:
                            self.dns_query = dns.qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                            self.dns_type = dns.qd.qtype
                        except Exception:
                            pass

            # Parse ICMP
            elif pkt.haslayer(ICMP):
                self.protocol = "ICMP"


class PacketSniffer:
    """Captures network packets asynchronously and dispatches them to a processor callback."""
    def __init__(self, callback, interface=None, pcap_file=None):
        self.callback = callback
        self.interface = interface
        self.pcap_file = pcap_file
        self.stop_event = threading.Event()
        self._thread = None

    def _packet_handler(self, pkt):
        try:
            parsed = ParsedPacket(pkt.time, pkt)
            self.callback(parsed)
        except Exception as e:
            logger.error(f"Error handling packet in sniffer: {e}", exc_info=True)

    def _run_sniff(self):
        logger.info("Packet sniffer thread started.")
        try:
            if self.pcap_file:
                logger.info(f"Reading packets from offline file: {self.pcap_file}")
                # read offline PCAP
                pkts = rdpcap(self.pcap_file)
                for pkt in pkts:
                    if self.stop_event.is_set():
                        break
                    self._packet_handler(pkt)
                logger.info("Finished reading PCAP file.")
            else:
                if self.interface:
                    logger.info(f"Sniffing live traffic on interface: {self.interface}")
                    sniff(
                        iface=self.interface,
                        prn=self._packet_handler,
                        store=0,
                        stop_filter=lambda x: self.stop_event.is_set()
                    )
                else:
                    logger.info("Sniffing live traffic on default interface(s)")
                    sniff(
                        prn=self._packet_handler,
                        store=0,
                        stop_filter=lambda x: self.stop_event.is_set()
                    )
        except Exception as e:
            logger.error(f"Sniffer execution error: {e}", exc_info=True)

    def start(self):
        self.stop_event.clear()
        self._thread = threading.Thread(target=self._run_sniff, daemon=True)
        self._thread.start()

    def stop(self):
        logger.info("Stopping packet sniffer...")
        self.stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)
            logger.info("Packet sniffer stopped.")
