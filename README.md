
import asyncio
import logging
import socket
import struct
import subprocess
import time
import json
import threading
import collections
import ipaddress
import os
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum, auto
from datetime import datetime, timezone

# --- Configuration ---

class Protocol(Enum):
    TCP = auto()
    UDP = auto()
    ICMP = auto()
    DNS = auto()
    HTTP = auto()

class Severity(Enum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

@dataclass
class SentinelConfig:
    # ... existing fields ...

    # Offensive/Active Parameters — OFF by default, must be opted in
    enable_active_recon: bool = False
    authorized_targets: List[str] = field(default_factory=list)  # explicit, non-empty required
    recon_interval: int = 300
    scan_ports: List[int] = field(default_factory=lambda: [22, 80, 443, 8080, 3306])
    scan_concurrency: int = 10
    scan_timeout: float = 1.5

    def recon_is_authorized(self) -> bool:
        return self.enable_active_recon and len(self.authorized_targets) > 0
    # Offensive/Active Parameters — OFF by default, must be opted in
    enable_active_recon: bool = False
    authorized_targets: List[str] = field(default_factory=list)  # explicit, non-empty required
    recon_interval: int = 300
    scan_ports: List[int] = field(default_factory=lambda: [22, 80, 443, 8080, 3306])
    scan_concurrency: int = 10
    scan_timeout: float = 1.5

    def recon_is_authorized(self) -> bool:
        return self.enable_active_recon and len(self.authorized_targets) > 0
        async def _active_recon_loop(self):
    if not self.config.recon_is_authorized():
        self.logger.info("Active recon disabled (no authorized targets).")
        return

    for target in self.config.authorized_targets:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            self.logger.error(f"Recon target {target!r} is not a valid IP; refusing to scan.")
            return

    while self.is_running:
        for target in self.config.authorized_targets:
            self.logger.info(
                f"Active recon: {target} ports={self.config.scan_ports} "
                f"(authorized by config)"
            )
            await self._async_port_scan(
                target, self.config.scan_ports, self.config.scan_concurrency
            )
        await asyncio.sleep(self.config.recon_interval)
    
     # Defensive Parameters
    enable_anti_scan: bool = True
    scan_threshold: int = 10  # Unique ports per IP in window
    scan_window: int = 10     # Seconds
    enable_anomaly: bool = True
    baseline_window: int = 300
    threshold_deviation: float = 3.0
    blocked_domains: List[str] = field(default_factory=lambda: ['malware.com', 'tracker.net'])
    allowed_subnets: List[str] = field(default_factory=lambda: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'])
    
    # Offensive/Active Parameters
    enable_active_recon: bool = True
    recon_targets: List[str] = field(default_factory=lambda: []) # IPs to probe
    recon_interval: int = 300
    scan_ports: List[int] = field(default_factory=lambda: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080])
    scan_concurrency: int = 20
    
    # Reporting
    report_interval: int = 60
    report_dir: str = './sentinel_reports'
    log_file: str = 'sentinel.log'

# --- Data Classes ---

@dataclass
class NetworkEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    payload_preview: str = ""
    length: int = 0
    severity: Severity = Severity.INFO
    category: str = 'normal'
    metadata: Dict = field(default_factory=dict)

# --- Core Engine ---

class TermuxSentinel:
    def __init__(self, config: SentinelConfig):
        self.config = config
        self.events: collections.deque = collections.deque(maxlen=5000)
        self.ip_stats: Dict[str, Dict] = collections.defaultdict(lambda: {'bytes': 0, 'pkts': 0, 'ports': set(), 'last_seen': 0})
        self.dns_cache: Dict[str, float] = {}
        self.baseline: Dict[str, float] = {}
        self.is_running = True
        self.active_tasks: List[asyncio.Task] = []
        
        os.makedirs(self.config.report_dir, exist_ok=True)
        self._setup_logging()

    def _setup_logging(self):
        logger = logging.getLogger('Sentinel')
        logger.setLevel(logging.INFO)
        handler = logging.FileHandler(self.config.log_file)
        handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s: %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        # Also print to console
        console = logging.StreamHandler()
        console.setLevel(logging.INFO)
        logger.addHandler(console)
        self.logger = logger

    def _log_event(self, event: NetworkEvent):
        self.events.append(event)
        if event.severity >= Severity.MEDIUM:
            self.logger.info(f"[{event.severity.name}] {event.category} | {event.src_ip}:{event.src_port} -> {event.dst_ip}:{event.dst_port} | {event.metadata}")

    # --- Defensive Logic ---

    def _process_traffic(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: Protocol, payload: bytes = b'', length: int = 0):
        now = time.time()
        
        # Update Stats
        self.ip_stats[src_ip]['bytes'] += length
        self.ip_stats[src_ip]['pkts'] += 1
        self.ip_stats[src_ip]['ports'].add(dst_port)
        self.ip_stats[src_ip]['last_seen'] = now
        
        # 1. Anti-Scan Detection
        if self.config.enable_anti_scan:
            self._detect_scan(src_ip, now)
            
        # 2. Anomaly Detection (Size-based)
        if self.config.enable_anomaly:
            self._detect_anomaly(src_ip, length, now)
            
        # 3. Payload Inspection (DNS/HTTP)
        if payload:
            self._inspect_payload(src_ip, dst_ip, dst_port, proto, payload)

    def _detect_scan(self, ip: str, now: float):
        # Simple sliding window approximation: if too many unique ports recently
        if len(self.ip_stats[ip]['ports']) > self.config.scan_threshold:
            # Check if these ports were hit recently
            recent_ports = [p for p in self.ip_stats[ip]['ports'] if now - self.ip_stats[ip]['last_seen'] < self.config.scan_window]
            if len(recent_ports) > self.config.scan_threshold:
                self._log_event(NetworkEvent(now, ip, 'N/A', 0, 0, Protocol.TCP, "", 0, Severity.HIGH, 'port_scan', {'ports': list(self.ip_stats[ip]['ports'])[:10]}))
                self.ip_stats[ip]['ports'] = set() # Reset

    def _detect_anomaly(self, src_ip: str, length: int, now: float):
        key = src_ip
        stats = self.ip_stats[src_ip]
        if stats['pkts'] > 10:
            if key not in self.baseline:
                self.baseline[key] = stats['bytes'] / stats['pkts']
            else:
                baseline_avg = self.baseline[key]
                if baseline_avg > 0:
                    deviation = abs(length - baseline_avg)
                    if deviation > self.config.threshold_deviation * baseline_avg:
                        self._log_event(NetworkEvent(now, src_ip, 'N/A', 0, 0, Protocol.TCP, "", length, Severity.MEDIUM, 'anomaly', {'baseline': baseline_avg, 'current': length}))

    def _inspect_payload(self, src_ip: str, dst_ip: str, dst_port: int, proto: Protocol, payload: bytes):
        payload_str = payload.decode('utf-8', errors='ignore')
        
        # DNS Inspection
        if dst_port == 53 or proto == Protocol.DNS:
            domains = self._extract_dns_domains(payload_str)
            for domain in domains:
                if any(blocked in domain for blocked in self.config.blocked_domains):
                    self._log_event(NetworkEvent(time.time(), src_ip, dst_ip, 0, 53, Protocol.DNS, domain, len(payload), Severity.HIGH, 'dns_block', {'domain': domain}))
                self.dns_cache[domain] = time.time()
                
        # HTTP Inspection
        if dst_port in [80, 8080, 3128] or proto == Protocol.HTTP:
            if b'GET' in payload or b'POST' in payload:
                self._log_event(NetworkEvent(time.time(), src_ip, dst_ip, 0, dst_port, Protocol.HTTP, payload_str[:100], len(payload), Severity.INFO, 'http_request', {'url': payload_str.split(' ')[1] if ' ' in payload_str else 'unknown'}))

    def _extract_dns_domains(self, dns_data: str) -> List[str]:
        # Simple heuristic: look for quoted strings or common domain patterns
        import re
        # DNS queries are binary, but if this is DoH or text-based, parse it. 
        # For raw DNS, we'd need a parser. Here we assume text or simple extraction.
        domains = re.findall(r'[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', dns_data)
        return list(set(domains))

    # --- Offensive/Active Logic ---

    async def _active_recon_loop(self):
        """Periodically scans targets for open ports and services."""
        while self.is_running:
            if self.config.enable_active_recon and self.config.recon_targets:
                for target in self.config.recon_targets:
                    self.logger.info(f"Active Recon: Scanning {target} on ports {self.config.scan_ports}")
                    await self._async_port_scan(target, self.config.scan_ports, self.config.scan_concurrency)
            await asyncio.sleep(self.config.recon_interval)

    async def _async_port_scan(self, host: str, ports: List[int], concurrency: int):
        sem = asyncio.Semaphore(concurrency)
        
        async def check_port(port: int):
            async with sem:
                try:
                    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.5)
                    writer.close()
                    await writer.wait_closed()
                    self._log_event(NetworkEvent(time.time(), '0.0.0.0', host, 0, port, Protocol.TCP, "", 0, Severity.INFO, 'open_port', {'host': host, 'port': port}))
                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    pass

        await asyncio.gather(*[check_port(p) for p in ports])

    # --- Local Traffic Capture (Non-Root) ---

    async def _local_listener(self, port: int):
        """Listens on local ports to capture traffic directed to this device."""
        try:
            server = await asyncio.start_server(self._handle_local_client, self.config.local_ip, port)
            self.logger.debug(f"Listening on port {port}")
            async with server:
                await server.serve_forever()
        except OSError as e:
            self.logger.warning(f"Failed to bind port {port}: {e}")

    async def _handle_local_client(self, reader, writer):
        peer = writer.get_extra_info('peername')
        if not peer:
            return
        src_ip, src_port = peer[0], peer[1]
        dst_ip, dst_port = self.config.local_ip, writer.get_extra_info('sockname')[1]
        
        try:
            data = await reader.read(2048)
            if data:
                # Determine protocol based on port
                proto = Protocol.HTTP if dst_port in [80, 8080, 3128] else (Protocol.DNS if dst_port == 53 else Protocol.TCP)
                self._process_traffic(src_ip, dst_ip, src_port, dst_port, proto, data, len(data))
        except Exception as e:
            self.logger.debug(f"Error handling client: {e}")
        finally:
            writer.close()

    # --- Reporting ---

    async def _report_loop(self):
        while self.is_running:
            await asyncio.sleep(self.config.report_interval)
            self._generate_report()

    def _generate_report(self):
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": socket.gethostname(),
            "stats": {
                "total_events": len(self.events),
                "unique_ips": len(self.ip_stats),
                "top_talkers": sorted(
                    [(ip, data['bytes']) for ip, data in self.ip_stats.items()], 
                    key=lambda x: x[1], 
                    reverse=True
                )[:10]
            },
            "alerts": [vars(e) for e in self.events if e.severity >= Severity.MEDIUM]
        }
        report_path = f"{self.config.report_dir}/sentinel_report_{int(time.time())}.json"
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        self.logger.info(f"Report saved: {report_path}")

    # --- Main Loop ---

    async def start(self):
        self.logger.info("Starting Termux Sentinel...")
        self.logger.info(f"Config: Anti-scan={self.config.enable_anti_scan}, Recon={self.config.enable_active_recon}, Ports={self.config.listen_ports}")
        
        # Start Local Listeners
        for port in self.config.listen_ports:
            self.active_tasks.append(asyncio.create_task(self._local_listener(port)))
        
        # Start Active Recon
        if self.config.enable_active_recon:
            self.active_tasks.append(asyncio.create_task(self._active_recon_loop()))
        
        # Start Reporting
        self.active_tasks.append(asyncio.create_task(self._report_loop()))
        
        try:
            await asyncio.gather(*self.active_tasks)
        except asyncio.CancelledError:
            self.logger.info("Sentinel stopped.")

    def stop(self):
        self.is_running = False
        for task in self.active_tasks:
            task.cancel()

# --- CLI Entry Point ---

import argparse

def main():
    parser = argparse.ArgumentParser(description="Termux Sentinel (local listener + optional authorized recon)")
    parser.add_argument("--enable-recon", action="store_true",
                        help="Enable active recon. Requires --authorized-target at least once.")
    parser.add_argument("--authorized-target", action="append", default=[],
                        help="IP you own/administer and authorize scanning of. Repeatable.")
    args = parser.parse_args()

    if args.enable_recon and not args.authorized_target:
        parser.error("--enable-recon requires at least one --authorized-target you own.")

    config = SentinelConfig(
        # Bind loopback by default; opt into 0.0.0.0 explicitly if you want LAN exposure
        local_ip="127.0.0.1",
        listen_ports=[8080, 8443, 5353],       # unprivileged, user-controlled
        enable_anti_scan=True,
        scan_threshold=5,
        enable_anomaly=True,
        blocked_domains=["ads.doubleclick.net", "tracker.example.com"],
        enable_active_recon=args.enable_recon,
        authorized_targets=args.authorized_target,
        scan_ports=[22, 80, 443, 8080, 3306],
        scan_concurrency=10,
        report_interval=30,
    )

    sentinel = TermuxSentinel(config)
    try:
        asyncio.run(sentinel.start())
    except KeyboardInterrupt:
        sentinel.stop()
        print("\nSentinel terminated.")


def main():
    # Termux Specific Configuration
    # Adjust listen_ports to match services running on your device
    config = SentinelConfig(
        local_ip='0.0.0.0',
        listen_ports=[80, 443, 8080, 53, 3389], # Common ports
        enable_anti_scan=True,
        scan_threshold=5, # Lower for mobile networks (more noise)
        enable_anomaly=True,
        blocked_domains=['ads.doubleclick.net', 'tracker.example.com'],
        allowed_subnets=['192.168.0.0/16', '10.0.0.0/8'],
        enable_active_recon=True,
        recon_targets=['192.168.1.1', '8.8.8.8'], # Example: Router and DNS
        scan_ports=[22, 80, 443, 8080, 3306],
        scan_concurrency=10,
        report_interval=30
    )
    
    sentinel = TermuxSentinel(config)
    
    try:
        asyncio.run(sentinel.start())
    except KeyboardInterrupt:
        sentinel.stop()

        
        print("\nSentinel terminated.")

if __name__ == '__main__':
    main()
