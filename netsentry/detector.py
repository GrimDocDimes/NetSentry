import time
import logging
from collections import defaultdict, deque
import numpy as np
import configparser

logger = logging.getLogger("netsentry.detector")

class Alert:
    def __init__(self, rule_name, severity, description, src_ip=None, dst_ip=None, details=None):
        self.timestamp = time.time()
        self.rule_name = rule_name
        self.severity = severity # INFO, WARNING, CRITICAL
        self.description = description
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.details = details or {}

    def to_dict(self):
        return {
            "timestamp": time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.timestamp)),
            "rule_name": self.rule_name,
            "severity": self.severity,
            "description": self.description,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "details": self.details
        }


class PacketDetector:
    """Analyzes network packets to flag intrusions, spoofing, and statistical anomalies."""
    def __init__(self, config_path="config.ini", alert_callback=None):
        self.alert_callback = alert_callback
        self.config_path = config_path
        self.load_config()

        # State tracking
        self.arp_cache = {} # IP -> MAC
        
        # Threat detection tracking
        self.port_scan_tracker = defaultdict(list) # IP -> list of (timestamp, port)
        self.icmp_tracker = defaultdict(list) # IP -> list of timestamps
        self.dns_queries_seen = defaultdict(int)
        
        # Statistical anomaly tracking
        # We track packet counts per IP in discrete 1-second bins.
        self.packet_count_current_sec = defaultdict(int)
        self.ip_history = defaultdict(lambda: deque(maxlen=self.anomaly_window)) # IP -> history of per-second packet counts
        self.last_stats_update = time.time()

        # Whitelist blocking scenario tracking
        self.alerted_unauthorized_macs = set()
        self.blocked_macs = set()

    def load_config(self):
        config = configparser.ConfigParser()
        config.read(self.config_path)
        
        # General
        self.threshold = int(config.get("General", "Threshold", fallback="100"))
        
        # Signatures
        self.port_scan_thresh = int(config.get("Signatures", "PortScanThreshold", fallback="20"))
        self.port_scan_window = int(config.get("Signatures", "PortScanWindow", fallback="10"))
        self.icmp_flood_thresh = int(config.get("Signatures", "IcmpFloodThreshold", fallback="30"))
        self.dns_tunnel_thresh = int(config.get("Signatures", "DnsTunnelThreshold", fallback="50"))

        # Anomaly
        self.anomaly_enabled = config.get("Anomaly", "Enabled", fallback="True").lower() == 'true'
        self.anomaly_window = int(config.get("Anomaly", "WindowSize", fallback="30"))
        self.z_score_thresh = float(config.get("Anomaly", "ZScoreThreshold", fallback="3.0"))
        self.min_baseline_rate = int(config.get("Anomaly", "MinBaselineRate", fallback="10"))

        # Whitelist
        whitelist_str = config.get("Whitelist", "Devices", fallback="")
        self.whitelist = {mac.strip().lower() for mac in whitelist_str.split(",") if mac.strip()}

    def update_whitelist_config(self):
        """Saves current whitelist back to config file."""
        config = configparser.ConfigParser()
        config.read(self.config_path)
        if not config.has_section("Whitelist"):
            config.add_section("Whitelist")
        config.set("Whitelist", "Devices", ", ".join(self.whitelist))
        with open(self.config_path, "w") as f:
            config.write(f)

    def trigger_alert(self, alert):
        logger.warning(f"ALERT [{alert.severity}] {alert.rule_name}: {alert.description}")
        if self.alert_callback:
            self.alert_callback(alert)

    def calculate_entropy(self, s):
        """Calculates Shannon Entropy of a string using numpy."""
        if not s:
            return 0.0
        _, counts = np.unique(list(s), return_counts=True)
        probs = counts / len(s)
        return -np.sum(probs * np.log2(probs))

    def process_packet(self, pkt):
        # Update raw counters for statistical anomaly detection
        now = time.time()
        
        # Track packets per source IP
        if pkt.src_ip:
            self.packet_count_current_sec[pkt.src_ip] += 1

        # Check Whitelist violations if MAC matches
        if pkt.src_mac:
            mac = pkt.src_mac.lower()
            if mac not in self.whitelist and mac not in self.blocked_macs:
                if mac not in self.alerted_unauthorized_macs:
                    self.alerted_unauthorized_macs.add(mac)
                    self.trigger_alert(Alert(
                        rule_name="Unauthorized Device",
                        severity="WARNING",
                        description=f"Device with MAC {mac} is not whitelisted!",
                        src_ip=pkt.src_ip,
                        details={"mac": mac}
                    ))

        # 1. ARP Spoofing Detection
        if pkt.protocol == "ARP":
            self._check_arp_spoof(pkt)
            return

        # 2. Port Scan Detection (TCP SYN packets)
        if pkt.protocol in ["TCP", "HTTP"] and pkt.tcp_flags and "S" in pkt.tcp_flags and "A" not in pkt.tcp_flags:
            self._check_port_scan(pkt, now)

        # 3. ICMP Flood Detection
        if pkt.protocol == "ICMP":
            self._check_icmp_flood(pkt, now)

        # 4. DNS Tunneling Detection
        if pkt.protocol == "DNS" and pkt.dns_query:
            self._check_dns_tunnel(pkt)

        # 5. HTTP Malicious Keyword Detection
        if pkt.protocol == "HTTP":
            self._check_http_payload(pkt)

    def process_time_based_anomalies(self):
        """Performs statistical anomaly detection on rolling packet counts. Should be called periodically (every 1s)."""
        now = time.time()
        elapsed = now - self.last_stats_update
        if elapsed < 1.0:
            return

        # We bin current packet rates
        current_rates = self.packet_count_current_sec.copy()
        self.packet_count_current_sec.clear()
        self.last_stats_update = now

        for ip, count in current_rates.items():
            # Add current rate to history
            history = self.ip_history[ip]
            
            # Anomaly checks using numpy Z-score
            if self.anomaly_enabled and len(history) >= 5: # Require at least 5 baseline points
                hist_arr = np.array(history)
                mean = np.mean(hist_arr)
                std = np.std(hist_arr)
                
                if std > 0:
                    z_score = (count - mean) / std
                    if z_score > self.z_score_thresh and count > self.min_baseline_rate:
                        details = {
                            "current_rate": count,
                            "baseline_mean": round(float(mean), 2),
                            "baseline_std": round(float(std), 2),
                            "z_score": round(float(z_score), 2)
                        }
                        self.trigger_alert(Alert(
                            rule_name="Statistical Anomaly",
                            severity="WARNING",
                            description=f"Traffic spike anomaly detected from IP {ip}! (Z-Score: {details['z_score']}, Rate: {count} pkts/s)",
                            src_ip=ip,
                            details=details
                        ))

            # Store in history queue
            history.append(count)

        # Also check static threshold
        for ip, count in current_rates.items():
            if count > self.threshold:
                self.trigger_alert(Alert(
                    rule_name="DDoS / Rate Limit Exceeded",
                    severity="CRITICAL",
                    description=f"IP {ip} exceeded general packet threshold ({count} > {self.threshold} pkts/s)!",
                    src_ip=ip,
                    details={"rate": count, "threshold": self.threshold}
                ))
                # Trigger suspicious behavior whitelisting removal if MAC is known
                self._check_and_block_malicious_mac_by_ip(ip)

    def _check_arp_spoof(self, pkt):
        ip = pkt.arp_psrc
        mac = pkt.arp_hwsrc.lower()
        if not ip or not mac:
            return

        # Detect MAC conflict
        if ip in self.arp_cache:
            prev_mac = self.arp_cache[ip].lower()
            if prev_mac != mac:
                self.trigger_alert(Alert(
                    rule_name="ARP Spoofing",
                    severity="CRITICAL",
                    description=f"ARP table change detected: IP {ip} MAC changed to {mac}. Previous was {prev_mac}!",
                    src_ip=ip,
                    details={"ip": ip, "new_mac": mac, "old_mac": prev_mac}
                ))
                # Block the spoofing device if it was whitelisted
                self._remove_device_from_whitelist(prev_mac)
                self._remove_device_from_whitelist(mac)
        else:
            self.arp_cache[ip] = mac
            logger.info(f"ARP cache updated: IP {ip} -> MAC {mac}")

    def _check_port_scan(self, pkt, now):
        ip = pkt.src_ip
        port = pkt.dst_port
        if not ip or not port:
            return

        # Record scan attempt
        self.port_scan_tracker[ip].append((now, port))
        
        # Filter window
        cutoff = now - self.port_scan_window
        window_attempts = [item for item in self.port_scan_tracker[ip] if item[0] >= cutoff]
        self.port_scan_tracker[ip] = window_attempts

        # Count unique ports
        unique_ports = {item[1] for item in window_attempts}
        if len(unique_ports) > self.port_scan_thresh:
            self.trigger_alert(Alert(
                rule_name="Port Scan Detected",
                severity="CRITICAL",
                description=f"Source IP {ip} scanned {len(unique_ports)} unique ports in {self.port_scan_window}s!",
                src_ip=ip,
                details={"unique_ports_count": len(unique_ports), "ports": list(unique_ports)[:10]}
            ))
            # Clear scan logs to prevent spamming duplicate alerts
            self.port_scan_tracker[ip].clear()
            self._check_and_block_malicious_mac_by_ip(ip)

    def _check_icmp_flood(self, pkt, now):
        ip = pkt.src_ip
        if not ip:
            return
        
        self.icmp_tracker[ip].append(now)
        
        # Filter window (last 1 second)
        cutoff = now - 1.0
        window_attempts = [t for t in self.icmp_tracker[ip] if t >= cutoff]
        self.icmp_tracker[ip] = window_attempts

        if len(window_attempts) > self.icmp_flood_thresh:
            self.trigger_alert(Alert(
                rule_name="ICMP Flood Detected",
                severity="CRITICAL",
                description=f"Source IP {ip} sending high volume of ICMP packets ({len(window_attempts)} pkts/s)!",
                src_ip=ip,
                details={"rate": len(window_attempts), "threshold": self.icmp_flood_thresh}
            ))
            self.icmp_tracker[ip].clear()
            self._check_and_block_malicious_mac_by_ip(ip)

    def _check_dns_tunnel(self, pkt):
        domain = pkt.dns_query
        labels = domain.split('.')
        for label in labels:
            if len(label) > self.dns_tunnel_thresh:
                self.trigger_alert(Alert(
                    rule_name="DNS Tunneling Suspicious Query",
                    severity="WARNING",
                    description=f"DNS Tunneling indicator: Label '{label[:20]}...' in domain '{domain}' exceeds length limit ({len(label)} > {self.dns_tunnel_thresh} chars)!",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    details={"domain": domain, "long_label": label, "length": len(label)}
                ))
                return
            
            # Entropy based detection for long labels (potential encrypted payload)
            if len(label) > 25:
                entropy = self.calculate_entropy(label)
                if entropy > 4.3: # Random strings have high entropy
                    self.trigger_alert(Alert(
                        rule_name="DNS Tunneling Entropy Outlier",
                        severity="WARNING",
                        description=f"High entropy DNS query label detected (entropy: {round(entropy, 2)} > 4.3). Potential data exfiltration!",
                        src_ip=pkt.src_ip,
                        dst_ip=pkt.dst_ip,
                        details={"domain": domain, "label": label, "entropy": round(entropy, 2)}
                    ))
                    return

    def _check_http_payload(self, pkt):
        host = pkt.http_host or ""
        uri = pkt.http_uri or ""
        
        malicious_keywords = ["malicious_string", "etc/passwd", "cmd.exe", "/bin/sh", "select ", "union select"]
        combined = f"{host}{uri}".lower()
        
        matched_kw = [kw for kw in malicious_keywords if kw in combined]
        if matched_kw:
            self.trigger_alert(Alert(
                rule_name="Malicious HTTP Request",
                severity="CRITICAL",
                description=f"HTTP signature match: Found suspicious keyword(s) {matched_kw} in request to Host: {host}, URI: {uri}",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                details={"host": host, "uri": uri, "keywords": matched_kw}
            ))

    def _check_and_block_malicious_mac_by_ip(self, ip):
        """Tries to resolve IP to MAC in ARP cache and automatically block/remove it from whitelist."""
        mac = self.arp_cache.get(ip)
        if mac:
            self._remove_device_from_whitelist(mac.lower())

    def _remove_device_from_whitelist(self, mac_address):
        mac = mac_address.lower()
        if mac in self.whitelist:
            self.whitelist.discard(mac)
            self.blocked_macs.add(mac)
            self.update_whitelist_config()
            self.trigger_alert(Alert(
                rule_name="Device Blocked",
                severity="CRITICAL",
                description=f"Device with MAC {mac} has been removed from whitelist and blocked due to suspicious activity!",
                details={"mac": mac}
            ))
            logger.info(f"Device with MAC {mac} has been removed from the whitelist and blocked.")
