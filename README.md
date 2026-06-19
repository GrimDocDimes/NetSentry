# NetSentry

NetSentry is a lightweight, Python-based Network Intrusion Detection System (NIDS). It sniffs live traffic or reads offline PCAP files, flags malicious signatures and statistical anomalies, and logs structured alerts to JSON/CSV.

## Key Features

* **Signature Detections**: Port scans (TCP SYN), ICMP floods, ARP spoofing, and DNS tunneling (query length & Shannon entropy).
* **Anomaly Detection**: Profiles packet rates per source IP and triggers warnings on statistical outliers (using NumPy Z-score).
* **TUI Dashboard**: Real-time terminal dashboard powered by Rich showing live statistics, active IPs, and scrolling alerts.
* **Logging**: Outputs structured logs in JSON Lines and CSV formats, plus optional SMTP email alerts.
* **Auto-Blocking**: Temporarily drops whitelisted MAC addresses from config if they perform suspicious activities.

## Quick Start

### Nix / NixOS

```bash
nix-shell
# Run tests
python3 scratch/test_detection.py
# Sniff live traffic (requires root)
sudo nix-shell --run "python3 netsentry_cli.py -i <interface>"
```

### Other Linux

```bash
pip3 install -r requirements.txt
# Run NetSentry
sudo python3 netsentry_cli.py -i <interface>
```

## Configuration (`config.ini`)

Configure thresholds, whitelisted devices, and SMTP credentials in `config.ini`:

```ini
[General]
Threshold = 100
EmailAlerts = False
AlertLogJson = netsentry_alerts.json
AlertLogCsv = netsentry_alerts.csv

[Signatures]
PortScanThreshold = 20
PortScanWindow = 10
IcmpFloodThreshold = 30
DnsTunnelThreshold = 50

[Anomaly]
Enabled = True
WindowSize = 30
ZScoreThreshold = 3.0
MinBaselineRate = 10

[Whitelist]
Devices = 16:6b:2e:30:v4:7c
```

## CLI Usage

```bash
# Sniff on eth0
sudo python3 netsentry_cli.py -i eth0

# Sniff headless (logs only)
sudo python3 netsentry_cli.py -i eth0 --headless

# Parse offline PCAP file
python3 netsentry_cli.py -f capture.pcap
```
