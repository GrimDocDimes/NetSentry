#!/usr/bin/env python3
import os
import sys
import argparse
import logging
import threading
import time

from netsentry.sniffer import PacketSniffer
from netsentry.detector import PacketDetector
from netsentry.logger import AlertLogger
from netsentry.dashboard import RichDashboard

# Setup standard logging to file (internal logs, not security alerts)
logging.basicConfig(
    filename='netsentry.log',
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] (%(name)s) - %(message)s'
)
logger = logging.getLogger("netsentry.main")

def parse_args():
    parser = argparse.ArgumentParser(
        description="NetSentry - Lightweight Network Intrusion Detection & Anomaly Logger",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 netsentry_cli.py -i eth0               # Sniff on eth0 with TUI dashboard
  sudo python3 netsentry_cli.py -i wlan0 --headless  # Sniff headless (logs only)
  python3 netsentry_cli.py -f sample.pcap            # Analyze offline PCAP file
        """
    )
    parser.add_argument("-i", "--interface", help="Network interface to sniff live traffic from")
    parser.add_argument("-f", "--file", help="Offline PCAP file to read and analyze")
    parser.add_argument("-c", "--config", default="config.ini", help="Path to config.ini file")
    parser.add_argument("--headless", action="store_true", help="Run in headless mode (no TUI dashboard, print to stdout)")
    parser.add_argument("--threshold", type=int, help="Override packet rate limit threshold")
    return parser.parse_args()

def main():
    args = parse_args()

    # Check for root permissions if live sniffing
    if not args.file and os.geteuid() != 0:
        print("[WARNING] Live packet capturing requires root/sudo privileges to open raw sockets.", file=sys.stderr)
        print("[INFO] Try running: sudo python3 netsentry_cli.py <options>", file=sys.stderr)
        print("[INFO] Or pass an offline PCAP file using: python3 netsentry_cli.py -f <file.pcap>\n", file=sys.stderr)

    # Initialize modules
    if not os.path.exists(args.config):
        print(f"[ERROR] Configuration file '{args.config}' not found. Please create one.")
        sys.exit(1)

    print("[*] Initializing NetSentry Logger...")
    alert_logger = AlertLogger(config_path=args.config)
    
    dashboard = None
    if not args.headless:
        print("[*] Initializing NetSentry Rich Dashboard...")
        dashboard = RichDashboard(interface=args.interface, pcap_file=args.file)

    # Define alert dispatcher
    def on_alert_triggered(alert):
        # 1. Log alert to JSON, CSV and send email
        alert_logger.log_alert(alert)
        # 2. Log alert to TUI dashboard if active
        if dashboard:
            dashboard.record_alert(alert)
        else:
            # Headless print to stdout
            color = "\033[91m" if alert.severity == "CRITICAL" else "\033[93m" if alert.severity == "WARNING" else "\033[92m"
            reset = "\033[0m"
            print(f"{color}[ALERT][{alert.severity}] {alert.rule_name}{reset}: {alert.description}")

    print("[*] Initializing NetSentry Detection Engine...")
    detector = PacketDetector(config_path=args.config, alert_callback=on_alert_triggered)
    
    # Apply CLI threshold overrides
    if args.threshold is not None:
        detector.threshold = args.threshold

    # Define packet dispatcher
    def on_packet_captured(parsed_pkt):
        # 1. Process packet in detector for threat signatures and statistics
        detector.process_packet(parsed_pkt)
        # 2. Update dashboard packet count stats
        if dashboard:
            dashboard.record_packet(parsed_pkt)

    print("[*] Initializing Network Sniffer...")
    sniffer = PacketSniffer(
        callback=on_packet_captured,
        interface=args.interface or detector.threshold, # Fallback interface logic if custom in config
        pcap_file=args.file
    )
    
    # Read interface from config General section if not supplied via CLI
    if not args.interface and not args.file:
        import configparser
        cfg = configparser.ConfigParser()
        cfg.read(args.config)
        conf_iface = cfg.get("General", "Interface", fallback="").strip()
        if conf_iface:
            sniffer.interface = conf_iface

    # Background thread to run statistical checks periodically (every 1s)
    stop_anomaly_thread = threading.Event()
    def anomaly_loop():
        while not stop_anomaly_thread.is_set():
            try:
                detector.process_time_based_anomalies()
            except Exception as e:
                logger.error(f"Error in anomaly check loop: {e}", exc_info=True)
            time.sleep(1.0)

    anomaly_thread = threading.Thread(target=anomaly_loop, daemon=True)

    # Start execution
    print("[*] Starting statistical anomaly check thread...")
    anomaly_thread.start()

    print("[*] Starting NetSentry packet sniffer...")
    sniffer.start()

    if dashboard:
        # Start TUI dashboard (blocks until stopped or KeyboardInterrupt)
        dashboard.start()
        try:
            # We keep main thread running or sleep
            while dashboard.stop_event.is_set() is False:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[*] KeyboardInterrupt received. Shutting down...")
        finally:
            dashboard.stop()
    else:
        # Headless run: loop and display basic status, blocks until Ctrl+C
        print("[*] NetSentry is running in headless mode. Press Ctrl+C to terminate.")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\n[*] KeyboardInterrupt received. Shutting down...")

    # Shutdown sequence
    print("[*] Stopping background threads...")
    stop_anomaly_thread.set()
    sniffer.stop()
    print("[+] NetSentry has been shut down successfully.")

if __name__ == "__main__":
    main()
