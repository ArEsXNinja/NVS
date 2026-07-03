"""
scanner_core.py — NVS Scanning Engine
All scanning logic: host discovery, port scanning, service detection,
OS fingerprinting, vulnerability mapping, and the QThread worker.

PEP 8 compliant. All heavy operations run in ScanWorker (QThread)
so the GUI remains fully responsive.
"""

from __future__ import annotations

import csv
import ipaddress
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QThread, pyqtSignal

from config import (
    BANNER_PATTERNS,
    OS_TTL_MAP,
    OS_WINDOW_HINTS,
    RISK_COLORS,
    SCAN_INTENSITY,
    SERVICE_MAP,
    SEVERITY_ORDER,
)

# ---------------------------------------------------------------------------
# CVE database path (same directory as this script)
# ---------------------------------------------------------------------------
_CVE_DB_PATH = Path(__file__).parent / "cve_db.csv"


# ===========================================================================
# 1.  Host Discovery
# ===========================================================================
class HostDiscovery:
    """Discovers live hosts via ARP (LAN) or ICMP/TCP fallback."""

    # Extended list of probe ports — covers CTF/THM boxes well
    # ConnectionRefusedError on ANY of these = host is UP (port just closed)
    _TCP_PROBE_PORTS: tuple[int, ...] = (
        22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
        1433, 1521, 2222, 3000, 3306, 3389, 4444, 4445, 5000, 5432,
        5800, 5900, 6379, 7001, 8000, 8008, 8080, 8443, 8888, 9000,
        9090, 9999, 10000, 11211, 27017, 31337,
    )

    def ping_sweep(
        self,
        cidr: str,
        timeout: float = 1.0,
        log_cb=None,
    ) -> list[str]:
        """
        Discover live hosts in *cidr*.

        Strategy:
          1. Resolve hostname → IP if needed.
          2. For a single host that looks remote (non-RFC-1918), skip ARP
             and go straight to TCP/ICMP probing.
          3. For LAN ranges, try ARP first then fall back to TCP/ICMP.

        Args:
            cidr: Network range, e.g. '192.168.1.0/24', single IP, or hostname.
            timeout: Per-probe timeout in seconds.
            log_cb: Optional callable(str) for progress messages.

        Returns:
            Sorted list of live IPv4 address strings.
        """
        # --- Resolve hostname if not an IP/CIDR ---
        resolved = self._resolve(cidr, log_cb)

        hosts = self._expand_cidr(resolved)
        if log_cb:
            log_cb(f"Target: {cidr} -> {len(hosts)} host(s) to probe")

        alive: list[str] = []

        # For a single host OR a remote (non-LAN) range: skip ARP entirely
        single_remote = len(hosts) == 1 or not self._is_lan_range(hosts)
        if single_remote:
            if log_cb:
                log_cb("Remote/single target — using TCP+ICMP discovery (skipping ARP)")
            alive = self._socket_sweep(hosts, timeout, log_cb)
        else:
            # LAN range: try ARP first
            try:
                alive = self._arp_sweep(hosts, timeout, log_cb)
                if log_cb:
                    log_cb(f"ARP sweep complete: {len(alive)} host(s) up")
                if not alive:
                    if log_cb:
                        log_cb("ARP found no hosts; falling back to TCP/ICMP…")
                    alive = self._socket_sweep(hosts, timeout, log_cb)
            except Exception as exc:
                if log_cb:
                    log_cb(f"ARP unavailable ({exc}); falling back to TCP/ICMP")
                alive = self._socket_sweep(hosts, timeout, log_cb)

        # Deduplicate and sort
        alive = list(set(alive))

        def _sort_key(ip_str: str):
            try:
                return (0, list(map(int, ip_str.split("."))))
            except ValueError:
                return (1, ip_str)

        return sorted(alive, key=_sort_key)

    # ------------------------------------------------------------------
    def _resolve(self, target: str, log_cb) -> str:
        """Resolve a hostname to an IP address string if needed."""
        # If it already looks like an IP or CIDR, pass through
        if re.match(r'^\d+\.\d+\.\d+\.\d+(/\d+)?$', target.strip()):
            return target.strip()
        try:
            ip = socket.gethostbyname(target.strip())
            if log_cb:
                log_cb(f"Resolved {target} -> {ip}")
            return ip
        except socket.gaierror:
            if log_cb:
                log_cb(f"Could not resolve hostname '{target}' — using as-is")
            return target.strip()

    def _is_lan_range(self, hosts: list[str]) -> bool:
        """Return True if the majority of hosts are RFC-1918 private addresses."""
        if not hosts:
            return False
        private_count = sum(
            1 for h in hosts
            if ipaddress.ip_address(h).is_private
        )
        return private_count > len(hosts) // 2

    def _expand_cidr(self, cidr: str) -> list[str]:
        """Return list of host addresses from CIDR or single IP."""
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            hosts = [str(h) for h in net.hosts()]
            # For a /32 (single host), ip_network.hosts() returns empty; include it
            return hosts if hosts else [str(net.network_address)]
        except ValueError:
            return [cidr.strip()]

    def _arp_sweep(
        self,
        hosts: list[str],
        timeout: float,
        log_cb,
    ) -> list[str]:
        """ARP ping sweep using scapy (requires Npcap on Windows, LAN only)."""
        import logging
        logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
        from scapy.layers.l2 import ARP, Ether  # type: ignore
        from scapy.sendrecv import srp           # type: ignore

        if log_cb:
            log_cb("Starting ARP sweep …")
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=hosts)
        answered, _ = srp(pkt, timeout=timeout, verbose=False)
        return [rcv.psrc for _, rcv in answered]

    def _socket_sweep(
        self,
        hosts: list[str],
        timeout: float,
        log_cb,
    ) -> list[str]:
        """
        ICMP echo socket + TCP connect sweep.
        Works for both LAN and remote (VPN/TryHackMe) targets.
        """
        alive: list[str] = []
        workers = min(256, max(len(hosts), 1))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(self._probe_host, h, timeout): h for h in hosts
            }
            for fut in as_completed(futures):
                host = futures[fut]
                try:
                    if fut.result():
                        alive.append(host)
                        if log_cb:
                            log_cb(f"Host up: {host}")
                except Exception:
                    pass
        return alive

    def _probe_host(self, host: str, timeout: float) -> bool:
        """
        Probe a host using ICMP then TCP.

        Key fix: ``ConnectionRefusedError`` means the host IS ALIVE —
        the port is just closed.  Only a true timeout / network
        unreachable means the host is down.
        """
        # 1. Try raw ICMP (works as Admin on Windows, or on Linux)
        try:
            if self._icmp_ping(host, timeout):
                return True
        except Exception:
            pass

        # 2. TCP connect over a broad list of common ports
        #    ConnectionRefusedError → host is UP (port closed) → return True
        #    socket.timeout / OSError(unreachable) → host may be down → continue
        for port in self._TCP_PROBE_PORTS:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return True  # connected → definitely up
            except ConnectionRefusedError:
                return True     # refused → host is UP, port just closed
            except (OSError, socket.timeout):
                continue        # timed-out or network error → try next port
        return False

    def _icmp_ping(self, host: str, timeout: float) -> bool:
        """
        Send a raw ICMP echo request and wait for a reply.
        Works on Windows without Npcap when run as Administrator.
        On permission error, returns False silently (TCP fallback handles it).
        """
        try:
            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_RAW,
                socket.IPPROTO_ICMP,
            )
            sock.settimeout(timeout)
            # ICMP echo request: type=8, code=0, id, seq, data
            payload = b"NVSping"
            icmp_type, icmp_code, icmp_checksum = 8, 0, 0
            icmp_id, icmp_seq = 1, 1
            header = struct.pack(
                "!BBHHH", icmp_type, icmp_code, icmp_checksum, icmp_id, icmp_seq
            )
            icmp_checksum = self._checksum(header + payload)
            header = struct.pack(
                "!BBHHH", icmp_type, icmp_code, icmp_checksum, icmp_id, icmp_seq
            )
            sock.sendto(header + payload, (host, 0))
            data, _ = sock.recvfrom(1024)
            sock.close()
            # ICMP reply type 0 = echo reply (byte 20 in raw IP packet)
            return len(data) >= 21 and data[20] == 0
        except PermissionError:
            return False  # Not admin; let TCP fallback handle it
        except (OSError, socket.timeout):
            return False

    @staticmethod
    def _checksum(msg: bytes) -> int:
        s = 0
        for i in range(0, len(msg), 2):
            w = (msg[i] << 8) + (msg[i + 1] if i + 1 < len(msg) else 0)
            s += w
        s = (s >> 16) + (s & 0xFFFF)
        s += s >> 16
        return ~s & 0xFFFF


# ===========================================================================
# 2.  Port Scanner
# ===========================================================================
class PortScanner:
    """Multi-threaded TCP connect scanner."""

    def tcp_connect_scan(
        self,
        host: str,
        ports: list[int],
        timeout: float = 1.0,
        max_workers: int = 150,
        stop_event=None,
    ) -> list[int]:
        """
        Scan *ports* on *host* via TCP connect.

        Args:
            host: Target IPv4 address.
            ports: List of port numbers to probe.
            timeout: Connect timeout per port.
            max_workers: Thread pool size.
            stop_event: threading.Event — if set, scan aborts early.

        Returns:
            Sorted list of open port numbers.
        """
        open_ports: list[int] = []

        def check(port: int) -> Optional[int]:
            if stop_event and stop_event.is_set():
                return None
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return port
            except (OSError, ConnectionRefusedError, socket.timeout):
                return None

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(check, p): p for p in ports}
            for fut in as_completed(futures):
                result = fut.result()
                if result is not None:
                    open_ports.append(result)

        return sorted(open_ports)


# ===========================================================================
# 3.  Service / Version Detector
# ===========================================================================
class ServiceDetector:
    """Banner grabbing + service pattern matching."""

    # Per-port probe strings to elicit banners
    _PROBES: dict[int, bytes] = {
        21:   b"",               # FTP sends banner on connect
        22:   b"",               # SSH sends banner on connect
        23:   b"",               # Telnet
        25:   b"EHLO nvs\r\n",
        80:   b"HEAD / HTTP/1.0\r\n\r\n",
        110:  b"",               # POP3 sends +OK on connect
        143:  b"",               # IMAP sends * OK
        443:  b"HEAD / HTTP/1.0\r\n\r\n",
        3306: b"",               # MySQL sends greeting
        5432: b"",               # PostgreSQL
        6379: b"INFO server\r\n",
        27017: b"",
    }
    _DEFAULT_PROBE = b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"

    def grab_banner(
        self,
        host: str,
        port: int,
        timeout: float = 2.0,
    ) -> tuple[str, str]:
        """
        Connect to host:port, send probe, read banner.

        Returns:
            (service_name, version_string) — may be ('Unknown', '')
        """
        probe = self._PROBES.get(port, self._DEFAULT_PROBE)
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                if probe:
                    sock.sendall(probe)
                raw = sock.recv(2048)
        except (OSError, socket.timeout, ConnectionRefusedError):
            return SERVICE_MAP.get(port, "Unknown"), ""

        service, version = self._parse_banner(raw, port)
        return service, version

    def _parse_banner(self, raw: bytes, port: int) -> tuple[str, str]:
        """Match raw banner bytes against known patterns."""
        for pattern, svc_name, grp in BANNER_PATTERNS:
            m = pattern.search(raw)
            if m:
                version = ""
                if grp:
                    try:
                        version = m.group(int(grp)).decode(errors="replace").strip()
                    except (IndexError, AttributeError):
                        pass
                return svc_name, version

        # Fallback: try printable ASCII decode
        try:
            text = raw[:256].decode("utf-8", errors="replace").strip()
            if text:
                return SERVICE_MAP.get(port, "Unknown"), text[:80]
        except Exception:
            pass

        return SERVICE_MAP.get(port, "Unknown"), ""


# ===========================================================================
# 4.  OS Fingerprinter
# ===========================================================================
class OSFingerprinter:
    """Estimate target OS via TTL and TCP window size heuristics."""

    def fingerprint(self, host: str, timeout: float = 2.0) -> str:
        """
        Send ICMP echo via scapy, inspect TTL in reply.
        Falls back to socket TTL if scapy unavailable.

        Returns:
            Human-readable OS guess string.
        """
        ttl = self._get_ttl_scapy(host, timeout)
        if ttl is None:
            ttl = self._get_ttl_socket(host, timeout)

        if ttl is None:
            return "Unknown"

        os_guess = self._ttl_to_os(ttl)
        return f"{os_guess} (TTL={ttl})"

    def _get_ttl_scapy(self, host: str, timeout: float) -> Optional[int]:
        try:
            import logging
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            from scapy.layers.inet import IP, ICMP  # type: ignore
            from scapy.sendrecv import sr1           # type: ignore

            pkt = IP(dst=host) / ICMP()
            reply = sr1(pkt, timeout=timeout, verbose=False)
            if reply:
                return reply.ttl
        except Exception:
            pass
        return None

    def _get_ttl_socket(self, host: str, timeout: float) -> Optional[int]:
        """Attempt TTL extraction via raw socket ICMP."""
        try:
            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_RAW,
                socket.IPPROTO_ICMP,
            )
            sock.settimeout(timeout)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
            # Re-use the ICMP send from HostDiscovery
            payload = b"NVSfp"
            header_bytes = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
            cs = HostDiscovery._checksum(header_bytes + payload)
            header_bytes = struct.pack("!BBHHH", 8, 0, cs, 1, 1)
            sock.sendto(header_bytes + payload, (host, 0))
            data, _ = sock.recvfrom(1024)
            sock.close()
            if len(data) > 8:
                ttl = data[8]  # TTL field in IP header
                return ttl
        except Exception:
            pass
        return None

    @staticmethod
    def _ttl_to_os(ttl: int) -> str:
        for (lo, hi), label in OS_TTL_MAP:
            if lo <= ttl <= hi:
                return label
        return f"Unknown OS (TTL={ttl})"


# ===========================================================================
# 5.  Vulnerability Mapper
# ===========================================================================
class VulnMapper:
    """Cross-reference service/version against local CSV CVE database."""

    def __init__(self, db_path: Path = _CVE_DB_PATH) -> None:
        self._entries: list[dict] = []
        self._load(db_path)

    def _load(self, path: Path) -> None:
        if not path.exists():
            return
        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                self._entries.append(row)

    def lookup(self, service: str, version: str = "") -> list[dict]:
        """
        Fuzzy-match *service* and optionally *version* against CVE db.

        Matching rules:
        1. The CVE's ``service`` field must appear (case-insensitive) in the
           target service name, or vice-versa.
        2. If the CVE has a ``version_pattern``, it must be a substring of
           the detected version string.

        Returns:
            List of matching CVE dicts ({cve_id, severity, cvss_score, description, remediation}).
        """
        svc_lower = service.lower()
        ver_lower = version.lower()
        results: list[dict] = []

        for entry in self._entries:
            db_svc = entry.get("service", "").lower()
            db_ver_pat = entry.get("version_pattern", "").lower().strip()

            # Service match
            if db_svc not in svc_lower and svc_lower not in db_svc:
                continue

            # Version match (if pattern specified)
            if db_ver_pat and db_ver_pat not in ver_lower and ver_lower not in db_ver_pat:
                # Handle ranges like "<9.3"
                if not self._version_in_range(ver_lower, db_ver_pat):
                    continue

            results.append({
                "cve_id":      entry.get("cve_id", ""),
                "severity":    entry.get("severity", "Info"),
                "cvss_score":  entry.get("cvss_score", "0.0"),
                "description": entry.get("description", ""),
                "remediation": entry.get("remediation", ""),
            })

        return results

    @staticmethod
    def _version_in_range(version_str: str, pattern: str) -> bool:
        """
        Very lightweight version range checker.
        Handles patterns like '<9.3', '2.4.49-2.4.50'.
        """
        if not version_str:
            return True  # unknown version: include it (conservative)
        try:
            if pattern.startswith("<"):
                bound = pattern[1:].strip().split(".")[0]
                ver_major = re.findall(r"\d+", version_str)
                if ver_major:
                    return int(ver_major[0]) < int(bound)
            if "-" in pattern:
                parts = pattern.split("-")
                return parts[0][:5] in version_str or parts[1][:5] in version_str
        except (ValueError, IndexError):
            pass
        return False


# ===========================================================================
# 5b. Vulnerability Advisor — wraps VulnMapper with enhanced assessments
# ===========================================================================
class VulnAdvisor:
    """
    Enhanced vulnerability analysis layer.

    Beyond CVE matching, provides:
    - Dangerous service warnings (e.g. Telnet, FTP cleartext)
    - Port risk classification (standard/non-standard/suspicious)
    - Host-level composite risk scoring
    - Remediation recommendations
    """

    def __init__(self, vuln_mapper: Optional[VulnMapper] = None) -> None:
        self._mapper = vuln_mapper or VulnMapper()
        # Import here to avoid circular import at module level
        from config import DANGEROUS_SERVICES, PORT_CATEGORIES
        self._dangerous = DANGEROUS_SERVICES
        self._port_cats = PORT_CATEGORIES

    def assess_port(
        self,
        service: str,
        version: str,
        port: int,
    ) -> dict:
        """
        Full assessment for a single port.

        Returns dict with keys:
            cves:       list[dict]  — matched CVEs
            warnings:   list[dict]  — dangerous service warnings
            risk:       str         — highest risk level
            category:   str         — port category (web/db/remote/…)
            remediation: list[str]  — combined remediation advice
        """
        # CVE lookup
        cves = self._mapper.lookup(service, version)

        # Dangerous service check
        warnings = []
        for svc_key, info in self._dangerous.items():
            if svc_key.lower() in service.lower() or service.lower() in svc_key.lower():
                warnings.append({
                    "type": "dangerous_service",
                    "service": svc_key,
                    "risk": info["risk"],
                    "reason": info["reason"],
                })
                break

        # Port category
        category = self._classify_port(port)

        # Determine highest risk
        all_risks = [c.get("severity", "None") for c in cves]
        all_risks += [w["risk"] for w in warnings]
        risk = compute_risk_level(
            [{"severity": r} for r in all_risks]
        ) if all_risks else "None"

        # Collect remediation
        remediation = []
        for c in cves:
            rem = c.get("remediation", "")
            if rem and rem not in remediation:
                remediation.append(rem)
        for w in warnings:
            remediation.append(f"⚠ {w['reason']}")

        return {
            "cves": cves,
            "warnings": warnings,
            "risk": risk,
            "category": category,
            "remediation": remediation,
        }

    def compute_host_score(self, ports_data: dict) -> dict:
        """
        Compute aggregate risk metrics for a host.

        Returns:
            {score: float 0-100, grade: str A-F, summary: str}
        """
        if not ports_data:
            return {"score": 0.0, "grade": "A", "summary": "No open ports"}

        severity_weights = {
            "Critical": 25, "High": 15, "Medium": 8,
            "Low": 3, "Info": 1, "None": 0,
        }

        total_penalty = 0
        for port_data in ports_data.values():
            risk = port_data.get("risk", "None")
            total_penalty += severity_weights.get(risk, 0)
            total_penalty += len(port_data.get("cves", [])) * 2

        score = min(100.0, total_penalty)
        if score >= 75:
            grade = "F"
        elif score >= 50:
            grade = "D"
        elif score >= 30:
            grade = "C"
        elif score >= 10:
            grade = "B"
        else:
            grade = "A"

        return {
            "score": score,
            "grade": grade,
            "summary": f"Risk score: {score:.0f}/100 (Grade {grade})",
        }

    def _classify_port(self, port: int) -> str:
        """Return the category name for a port number."""
        for cat, ports in self._port_cats.items():
            if port in ports:
                return cat
        return "unknown"


# ===========================================================================
# Helpers
# ===========================================================================
def compute_risk_level(cve_list: list[dict]) -> str:
    """Return the highest severity label from a list of CVE dicts."""
    if not cve_list:
        return "None"
    found = {c["severity"] for c in cve_list}
    for sev in SEVERITY_ORDER:
        if sev in found:
            return sev
    return "None"


# ===========================================================================
# QThread Worker — orchestrates the full scan pipeline
# ===========================================================================
class ScanWorker(QThread):
    """
    Runs the 5-stage scan pipeline in a background thread.
    Emits PyQt6 signals to update the GUI in real-time.
    """

    # Signals
    host_discovered = pyqtSignal(dict)          # {ip, status, os_guess}
    port_open = pyqtSignal(str, int, str, str)  # host, port, service, version
    vuln_found = pyqtSignal(str, int, list)     # host, port, [cve_dicts]
    vuln_advisory = pyqtSignal(str, int, dict)  # host, port, advisory_dict
    os_detected = pyqtSignal(str, str)          # host, os_guess
    progress_update = pyqtSignal(int)           # 0-100
    log_message = pyqtSignal(str)              # log text
    scan_complete = pyqtSignal(dict)           # full results dict
    error_occurred = pyqtSignal(str)           # error message

    def __init__(
        self,
        target: str,
        intensity: str = "normal",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.target = target
        self.intensity = intensity
        self._stop = False

        # Shared results store
        self.results: dict[str, dict] = {}

        # Sub-components
        self._discovery = HostDiscovery()
        self._port_scanner = PortScanner()
        self._svc_detector = ServiceDetector()
        self._os_fp = OSFingerprinter()
        self._vuln_mapper = VulnMapper()
        self._vuln_advisor = VulnAdvisor(self._vuln_mapper)

        # Threading stop-event for port scanner
        import threading
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """Signal the worker to stop gracefully."""
        self._stop = True
        self._stop_event.set()

    def run(self) -> None:
        """Main worker entry point — called by QThread.start()."""
        try:
            self._run_pipeline()
        except Exception as exc:
            self.error_occurred.emit(f"Scan error: {exc}")
        finally:
            self.scan_complete.emit(self.results)

    def _run_pipeline(self) -> None:
        cfg = SCAN_INTENSITY.get(self.intensity, SCAN_INTENSITY["normal"])

        # ── Stage 1: Host Discovery ──────────────────────────────────────
        self.log_message.emit(f"[Stage 1] Host discovery: {self.target}")
        hosts = self._discovery.ping_sweep(
            self.target,
            timeout=cfg["timeout"],
            log_cb=self.log_message.emit,
        )

        if not hosts:
            self.log_message.emit("No live hosts found.")
            return

        self.log_message.emit(
            f"Discovered {len(hosts)} live host(s): {', '.join(hosts)}"
        )

        total_stages = len(hosts) * 4  # port, banner, os, vuln per host
        completed = 0

        for host in hosts:
            if self._stop:
                break

            self.results[host] = {
                "status": "up",
                "os_guess": "",
                "ports": {},
            }
            self.host_discovered.emit({
                "ip": host,
                "status": "up",
                "os_guess": "Detecting…",
            })

            # ── Stage 2: Port Scanning ───────────────────────────────────
            self.log_message.emit(
                f"[Stage 2] Port scanning {host} "
                f"({len(cfg['ports'])} ports, {cfg['max_workers']} threads)"
            )
            open_ports = self._port_scanner.tcp_connect_scan(
                host,
                cfg["ports"],
                timeout=cfg["timeout"],
                max_workers=cfg["max_workers"],
                stop_event=self._stop_event,
            )
            completed += 1
            self.progress_update.emit(int(completed / total_stages * 100))

            if not open_ports:
                self.log_message.emit(f"  → No open ports on {host}")
                continue

            self.log_message.emit(
                f"  → Open ports on {host}: {', '.join(map(str, open_ports))}"
            )

            # ── Stage 3: Service / Banner Detection ──────────────────────
            self.log_message.emit(f"[Stage 3] Banner grabbing on {host}")
            for port in open_ports:
                if self._stop:
                    break
                svc, ver = self._svc_detector.grab_banner(
                    host, port, timeout=cfg["banner_timeout"]
                )
                self.results[host]["ports"][port] = {
                    "service": svc,
                    "version": ver,
                    "cves": [],
                }
                self.port_open.emit(host, port, svc, ver)
                self.log_message.emit(
                    f"  Port {port}/tcp → {svc}"
                    + (f" {ver}" if ver else "")
                )

            completed += 1
            self.progress_update.emit(int(completed / total_stages * 100))

            # ── Stage 4: OS Fingerprinting ───────────────────────────────
            self.log_message.emit(f"[Stage 4] OS fingerprinting {host}")
            os_guess = self._os_fp.fingerprint(host, timeout=cfg["timeout"] + 0.5)
            self.results[host]["os_guess"] = os_guess
            self.os_detected.emit(host, os_guess)
            self.log_message.emit(f"  → OS estimate: {os_guess}")

            completed += 1
            self.progress_update.emit(int(completed / total_stages * 100))

            # ── Stage 5: Vulnerability Mapping + Advisory ────────────────
            self.log_message.emit(f"[Stage 5] Vulnerability mapping on {host}")
            for port, port_data in self.results[host]["ports"].items():
                if self._stop:
                    break
                # Enhanced assessment via VulnAdvisor
                advisory = self._vuln_advisor.assess_port(
                    port_data["service"], port_data["version"], port
                )
                cves = advisory["cves"]
                port_data["cves"] = cves
                port_data["risk"] = advisory["risk"]
                port_data["warnings"] = advisory["warnings"]
                port_data["category"] = advisory["category"]
                port_data["remediation"] = advisory["remediation"]
                if cves:
                    self.vuln_found.emit(host, port, cves)
                    self.log_message.emit(
                        f"  Port {port} ({port_data['service']}): "
                        f"{len(cves)} CVE(s) — Risk: {advisory['risk']}"
                    )
                # Emit warnings for dangerous services
                for w in advisory["warnings"]:
                    self.log_message.emit(
                        f"  ⚠ Port {port}: {w['reason']}"
                    )
                # Emit full advisory for the UI
                self.vuln_advisory.emit(host, port, advisory)

            completed += 1
            self.progress_update.emit(int(completed / total_stages * 100))

        self.log_message.emit("Scan completed.")
        self.progress_update.emit(100)


# ===========================================================================
# 6.  Passive Packet Sniffer  (Wireshark-style passive capture)
# ===========================================================================
class PacketSniffer(QThread):
    """
    Passively captures packets flowing across a NIC using Scapy.

    Operation mode: PASSIVE — zero traffic is generated.
    The NIC is placed in promiscuous mode by Scapy/Npcap; all frames
    visible on that segment are decoded and emitted as structured dicts.

    Signals:
        packet_captured(dict)  — emitted for every captured packet
        log_message(str)       — status / error text
        error_occurred(str)    — fatal error (e.g. Npcap missing)
        stats_update(int, int) — (total_packets, bytes_total)
    """

    packet_captured = pyqtSignal(dict)   # structured packet info
    log_message     = pyqtSignal(str)
    error_occurred  = pyqtSignal(str)
    stats_update    = pyqtSignal(int, int)  # packet_count, bytes_total

    def __init__(
        self,
        iface: str = "",
        bpf_filter: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.iface      = iface
        self.bpf_filter = bpf_filter.strip()
        self._stop      = False
        self._count     = 0
        self._bytes     = 0
        self._start_ts: Optional[float] = None

    def stop(self) -> None:
        """Signal the capture thread to stop."""
        self._stop = True

    # ------------------------------------------------------------------
    # QThread entry point
    # ------------------------------------------------------------------
    def run(self) -> None:
        try:
            import logging
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            from scapy.sendrecv import sniff  # type: ignore
        except ImportError:
            self.error_occurred.emit(
                "Scapy is not installed.\n"
                "Run:  pip install scapy"
            )
            return

        self._start_ts = time.time()
        self._count    = 0
        self._bytes    = 0

        kwargs: dict = {
            "prn":   self._on_packet,
            "store": False,
            "stop_filter": lambda _: self._stop,
        }
        if self.iface:
            kwargs["iface"] = self.iface
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter

        self.log_message.emit(
            f"Capture started on '{self.iface or 'default'}'"
            + (f" | filter: {self.bpf_filter}" if self.bpf_filter else "")
        )

        try:
            sniff(**kwargs)
        except PermissionError:
            self.error_occurred.emit(
                "Permission denied — run NVS as Administrator "
                "and ensure Npcap is installed."
            )
        except OSError as exc:
            self.error_occurred.emit(f"Capture error: {exc}")
        except Exception as exc:  # noqa: BLE001
            self.error_occurred.emit(f"Unexpected capture error: {exc}")
        finally:
            self.log_message.emit(
                f"Capture stopped — {self._count} packet(s) / "
                f"{self._bytes} byte(s) total"
            )

    # ------------------------------------------------------------------
    # Per-packet callback  (called in the QThread context)
    # ------------------------------------------------------------------
    def _on_packet(self, pkt) -> None:
        """Parse a Scapy packet and emit a structured dict."""
        self._count += 1
        pkt_len = len(pkt)
        self._bytes += pkt_len

        ts_rel = (
            round(time.time() - self._start_ts, 6)
            if self._start_ts else 0.0
        )

        info = self._parse_packet(pkt)

        self.packet_captured.emit({
            "no":       self._count,
            "time":     ts_rel,
            "src":      info["src"],
            "dst":      info["dst"],
            "proto":    info["proto"],
            "length":   pkt_len,
            "info":     info["info"],
            "raw_hex":  bytes(pkt).hex(),
            "layers":   info["layers"],
        })

        # Emit stats every 10 packets to avoid overwhelming the GUI
        if self._count % 10 == 0:
            self.stats_update.emit(self._count, self._bytes)

    # ------------------------------------------------------------------
    # DPI-lite protocol detection
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_packet(pkt) -> dict:
        """
        Deep-inspect a Scapy packet and return a structured summary.

        Protocol priority:
          DNS (UDP 53) > HTTP (TCP 80/8080) > TLS (TCP 443/8443)
          > ICMP > ARP > TCP > UDP > Raw
        """
        try:
            # Lazy imports — only inside the thread
            from scapy.layers.inet import IP, TCP, UDP, ICMP  # type: ignore
            from scapy.layers.l2   import ARP, Ether          # type: ignore
        except ImportError:
            return {
                "src": "?", "dst": "?", "proto": "RAW",
                "info": "", "layers": "",
            }

        src = dst = proto = info = ""
        layers_list: list[str] = []

        # Walk layer names
        layer = pkt
        while layer:
            layers_list.append(layer.__class__.__name__)
            layer = layer.payload if hasattr(layer, "payload") else None

        # ── ARP ─────────────────────────────────────────────────────────
        if ARP in pkt:
            arp = pkt[ARP]
            src   = arp.psrc
            dst   = arp.pdst
            proto = "ARP"
            op    = "who-has" if arp.op == 1 else "is-at"
            if arp.op == 1:
                info = f"Who has {arp.pdst}? Tell {arp.psrc}"
            else:
                info = f"{arp.psrc} is at {arp.hwsrc}"
            return {"src": src, "dst": dst, "proto": proto,
                    "info": info, "layers": " / ".join(layers_list)}

        # Need IP layer from here on
        if IP not in pkt:
            eth_src = pkt.src if hasattr(pkt, "src") else "?"
            eth_dst = pkt.dst if hasattr(pkt, "dst") else "?"
            return {
                "src": eth_src, "dst": eth_dst, "proto": "L2",
                "info": layers_list[-1] if layers_list else "",
                "layers": " / ".join(layers_list),
            }

        ip  = pkt[IP]
        src = ip.src
        dst = ip.dst

        # ── ICMP ────────────────────────────────────────────────────────
        if ICMP in pkt:
            icmp  = pkt[ICMP]
            proto = "ICMP"
            icmp_types = {
                0: "Echo Reply", 3: "Dest Unreachable",
                8: "Echo Request", 11: "Time Exceeded",
            }
            type_name = icmp_types.get(icmp.type, f"Type {icmp.type}")
            info = f"{type_name} (id={getattr(icmp, 'id', 0)}, seq={getattr(icmp, 'seq', 0)})"
            return {"src": src, "dst": dst, "proto": proto,
                    "info": info, "layers": " / ".join(layers_list)}

        # ── UDP ─────────────────────────────────────────────────────────
        if UDP in pkt:
            udp   = pkt[UDP]
            sport = udp.sport
            dport = udp.dport

            # DNS
            try:
                from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore
                if DNS in pkt:
                    dns   = pkt[DNS]
                    proto = "DNS"
                    if dns.qr == 0 and DNSQR in dns:   # query
                        qname = dns[DNSQR].qname.decode(errors="replace").rstrip(".")
                        info  = f"Query: {qname}"
                    elif dns.qr == 1 and DNSRR in dns:  # response
                        rname = dns[DNSRR].rrname.decode(errors="replace").rstrip(".")
                        rdata = getattr(dns[DNSRR], "rdata", "")
                        info  = f"Response: {rname} → {rdata}"
                    else:
                        info = f"DNS (id={dns.id})"
                    return {"src": src, "dst": dst, "proto": proto,
                            "info": info, "layers": " / ".join(layers_list)}
            except Exception:
                pass

            proto = "UDP"
            info  = f"{sport} → {dport}  len={udp.len}"
            return {"src": src, "dst": dst, "proto": proto,
                    "info": info, "layers": " / ".join(layers_list)}

        # ── TCP ─────────────────────────────────────────────────────────
        if TCP in pkt:
            tcp   = pkt[TCP]
            sport = tcp.sport
            dport = tcp.dport
            flags = PacketSniffer._tcp_flags(tcp.flags)

            # TLS / HTTPS
            if dport in (443, 8443) or sport in (443, 8443):
                proto = "TLS"
                info  = f"{sport} → {dport}  [{flags}]"
                return {"src": src, "dst": dst, "proto": proto,
                        "info": info, "layers": " / ".join(layers_list)}

            # HTTP
            if dport in (80, 8080, 8000) or sport in (80, 8080, 8000):
                proto = "HTTP"
                raw_payload = bytes(tcp.payload)
                http_info   = PacketSniffer._parse_http(raw_payload)
                info = http_info or f"{sport} → {dport}  [{flags}]"
                return {"src": src, "dst": dst, "proto": proto,
                        "info": info, "layers": " / ".join(layers_list)}

            # Generic TCP
            proto = "TCP"
            info  = f"{sport} → {dport}  [{flags}]  seq={tcp.seq}"
            return {"src": src, "dst": dst, "proto": proto,
                    "info": info, "layers": " / ".join(layers_list)}

        # ── Fallback ─────────────────────────────────────────────────────
        proto = ip.proto_name if hasattr(ip, "proto_name") else str(ip.proto)
        info  = f"IP proto {ip.proto}"
        return {"src": src, "dst": dst, "proto": proto,
                "info": info, "layers": " / ".join(layers_list)}

    # ------------------------------------------------------------------
    @staticmethod
    def _tcp_flags(flags) -> str:
        flag_map = {
            "F": "FIN", "S": "SYN", "R": "RST",
            "P": "PSH", "A": "ACK", "U": "URG",
        }
        try:
            return " ".join(
                abbr for abbr, name in flag_map.items()
                if abbr in str(flags)
            ) or str(flags)
        except Exception:
            return str(flags)

    @staticmethod
    def _parse_http(payload: bytes) -> str:
        """Extract HTTP request line or status line from raw TCP payload."""
        try:
            text = payload[:512].decode("utf-8", errors="replace")
            first_line = text.split("\r\n")[0].strip()
            # Request: GET /path HTTP/1.x
            if first_line.startswith(("GET ", "POST ", "PUT ", "DELETE ",
                                       "HEAD ", "OPTIONS ", "PATCH ")):
                return first_line[:120]
            # Response: HTTP/1.x 200 OK
            if first_line.startswith("HTTP/"):
                return first_line[:120]
        except Exception:
            pass
        return ""

    # ------------------------------------------------------------------
    @staticmethod
    def list_interfaces() -> list[str]:
        """
        Return available network interface names via Scapy.
        Returns an empty list if Scapy or Npcap is unavailable.
        """
        try:
            import logging
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            from scapy.arch import get_if_list  # type: ignore
            return get_if_list()
        except Exception:
            return []
