import time
import threading
from collections import Counter, deque
from rich.live import Live
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align
from rich.console import Console

class RichDashboard:
    """A thread-safe, high-performance live Rich Terminal UI dashboard for NetSentry."""
    def __init__(self, interface=None, pcap_file=None):
        self.interface = interface
        self.pcap_file = pcap_file
        
        # Statistics (Thread-safe via locks)
        self.lock = threading.Lock()
        self.total_packets = 0
        self.total_alerts = 0
        self.protocol_counts = Counter()
        self.active_ips = Counter()
        self.recent_alerts = deque(maxlen=20) # Keep last 20 alerts
        self.start_time = time.time()
        self.current_pps = 0
        self.sec_packet_counter = 0
        self.last_pps_update = time.time()
        
        self.stop_event = threading.Event()
        self._thread = None

    def record_packet(self, pkt):
        """Records packet details for real-time visualization."""
        with self.lock:
            self.total_packets += 1
            self.sec_packet_counter += 1
            self.protocol_counts[pkt.protocol] += 1
            if pkt.src_ip:
                self.active_ips[pkt.src_ip] += 1

    def record_alert(self, alert):
        """Records a security alert for the live scrolling log."""
        with self.lock:
            self.total_alerts += 1
            self.recent_alerts.append(alert)

    def _calculate_pps(self):
        """Updates packets-per-second metric."""
        now = time.time()
        elapsed = now - self.last_pps_update
        if elapsed >= 1.0:
            with self.lock:
                self.current_pps = int(self.sec_packet_counter / elapsed)
                self.sec_packet_counter = 0
                self.last_pps_update = now

    def generate_layout(self) -> Layout:
        self._calculate_pps()
        
        # Setup base layout
        layout = Layout()
        layout.split(
            Layout(name="header", size=3),
            Layout(name="main", ratio=1),
            Layout(name="footer", size=1)
        )
        
        layout["main"].split_row(
            Layout(name="left", ratio=1),
            Layout(name="right", ratio=1)
        )
        
        layout["left"].split(
            Layout(name="stats", ratio=3),
            Layout(name="protocols", ratio=4)
        )
        
        # 1. Header
        uptime = int(time.time() - self.start_time)
        hrs, mins, secs = uptime // 3600, (uptime % 3600) // 60, uptime % 60
        source_info = f"PCAP: {self.pcap_file}" if self.pcap_file else f"Interface: {self.interface or 'All'}"
        
        header_text = Text.assemble(
            (" NetSentry Intrusion Detection & Anomaly Logger ", "bold white on red"),
            ("  |  ", "dim white"),
            (f"Source: {source_info}", "bold cyan"),
            ("  |  ", "dim white"),
            (f"Uptime: {hrs:02d}:{mins:02d}:{secs:02d}", "bold green"),
        )
        layout["header"].update(Panel(Align.center(header_text), border_style="red"))

        # 2. Stats Panel
        with self.lock:
            tot_pkts = self.total_packets
            tot_alrts = self.total_alerts
            curr_pps = self.current_pps

        stats_table = Table.grid(expand=True, padding=(0, 1))
        stats_table.add_column(justify="left", style="bold white")
        stats_table.add_column(justify="right", style="bold yellow")
        
        stats_table.add_row("Total Packets Analyzed:", f"{tot_pkts:,}")
        stats_table.add_row("Live Traffic Rate (PPS):", f"{curr_pps} pkts/sec")
        stats_table.add_row("Security Alerts Triggered:", f"{tot_alrts}")
        
        # Color alerts count
        alert_style = "red" if tot_alrts > 0 else "green"
        layout["stats"].update(Panel(
            Align.center(stats_table, vertical="middle"),
            title="[bold]System Statistics[/bold]",
            border_style=alert_style
        ))

        # 3. Protocols Panel
        with self.lock:
            prot_counts = self.protocol_counts.copy()
        
        proto_table = Table(expand=True, show_header=True, box=None)
        proto_table.add_column("Protocol", style="bold cyan")
        proto_table.add_column("Packets", justify="right")
        proto_table.add_column("Percentage", justify="right")
        
        total_proto = sum(prot_counts.values()) or 1
        for proto, count in prot_counts.items():
            pct = (count / total_proto) * 100
            proto_table.add_row(proto, f"{count:,}", f"{pct:.1f}%")

        layout["protocols"].update(Panel(
            proto_table,
            title="[bold]Protocol Breakdown[/bold]",
            border_style="cyan"
        ))

        # 4. Top Active IPs (Right Top / Side)
        with self.lock:
            top_ips = self.active_ips.most_common(10)
        
        ips_table = Table(expand=True, show_header=True, box=None)
        ips_table.add_column("Source IP Address", style="bold magenta")
        ips_table.add_column("Packet Count", justify="right")
        
        for ip, count in top_ips:
            ips_table.add_row(ip, f"{count:,}")

        # Let's split Right into Active IPs and Live Alert Log
        layout["right"].split(
            Layout(name="ips", ratio=3),
            Layout(name="alerts", ratio=5)
        )

        layout["ips"].update(Panel(
            ips_table,
            title="[bold]Top Traffic Source IPs[/bold]",
            border_style="magenta"
        ))

        # 5. Live Alert Log
        with self.lock:
            alerts_list = list(self.recent_alerts)
        
        alert_log_table = Table(expand=True, show_header=True, box=None)
        alert_log_table.add_column("Time", width=9, style="dim white")
        alert_log_table.add_column("Rule Name", width=22)
        alert_log_table.add_column("Severity", width=10)
        alert_log_table.add_column("Alert Description", style="white")

        for alert in alerts_list:
            t_str = time.strftime('%H:%M:%S', time.localtime(alert.timestamp))
            sev = alert.severity
            
            # Severity color
            if sev == "CRITICAL":
                sev_text = Text(sev, style="bold red")
                rule_style = "bold red"
            elif sev == "WARNING":
                sev_text = Text(sev, style="bold yellow")
                rule_style = "bold yellow"
            else:
                sev_text = Text(sev, style="bold green")
                rule_style = "bold green"
                
            alert_log_table.add_row(
                t_str,
                Text(alert.rule_name, style=rule_style),
                sev_text,
                alert.description
            )

        layout["alerts"].update(Panel(
            alert_log_table,
            title="[bold]Live Security Alerts Log (Most Recent)[/bold]",
            border_style="red"
        ))

        # 6. Footer
        layout["footer"].update(Align.center(Text("Press Ctrl+C to stop and exit NetSentry Threat Monitor safely.", style="dim italic white")))
        
        return layout

    def _run_ui_loop(self):
        console = Console()
        with Live(self.generate_layout(), console=console, refresh_per_second=4, screen=True) as live:
            while not self.stop_event.is_set():
                try:
                    live.update(self.generate_layout())
                    time.sleep(0.25)
                except KeyboardInterrupt:
                    break
                except Exception:
                    # Prevent UI crash from crashing sniffer threads
                    time.sleep(0.5)

    def start(self):
        self.stop_event.clear()
        self._thread = threading.Thread(target=self._run_ui_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)
