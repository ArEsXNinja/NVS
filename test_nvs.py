"""
test_nvs.py — Comprehensive test suite for NVS project
Tests: imports, config, scanner_core, interface, localhost scanning, report generation
"""
import importlib
import ipaddress
import os
import socket
import struct
import sys
import json
import tempfile
import csv
from pathlib import Path

# Ensure project root is on path
PROJECT = Path(__file__).parent
sys.path.insert(0, str(PROJECT))

PASS = 0
FAIL = 0
WARN = 0
LOG = []

def log(msg): LOG.append(msg); print(msg)
def ok(name): global PASS; PASS += 1; log(f"  ✅ PASS : {name}")
def fail(name, err=""): global FAIL; FAIL += 1; log(f"  ❌ FAIL : {name}{f' → {err}' if err else ''}")
def warn(name, msg=""): global WARN; WARN += 1; log(f"  ⚠️  WARN : {name}{f' → {msg}' if msg else ''}")

# ======================================================================
# 1.  Import Tests
# ======================================================================
log("\n═══════ 1. IMPORT TESTS ═══════")

modules_to_import = ["config", "scanner_core", "interface"]
imported = {}
for mod_name in modules_to_import:
    try:
        imported[mod_name] = importlib.import_module(mod_name)
        ok(f"import {mod_name}")
    except Exception as e:
        fail(f"import {mod_name}", str(e))

# ======================================================================
# 2.  Config Validation
# ======================================================================
log("\n═══════ 2. CONFIG VALIDATION ═══════")

config = imported.get("config")
if config:
    # Check essential exports
    for attr in ["WELL_KNOWN_PORTS", "HIGH_PORTS", "TOP_PORTS",
                 "SERVICE_MAP", "SCAN_INTENSITY", "BANNER_PATTERNS",
                 "OS_TTL_MAP", "OS_WINDOW_HINTS", "RISK_COLORS",
                 "SEVERITY_ORDER", "APP_NAME", "APP_VERSION", "REPORT_DIR_NAME"]:
        if hasattr(config, attr):
            ok(f"config.{attr} exists")
        else:
            fail(f"config.{attr} missing")

    # Validate port ranges
    if len(config.WELL_KNOWN_PORTS) == 1024:
        ok("WELL_KNOWN_PORTS has 1024 entries")
    else:
        fail(f"WELL_KNOWN_PORTS has {len(config.WELL_KNOWN_PORTS)} (expected 1024)")

    if len(config.TOP_PORTS) > 1024:
        ok(f"TOP_PORTS has {len(config.TOP_PORTS)} entries (well-known + high)")
    else:
        fail(f"TOP_PORTS only has {len(config.TOP_PORTS)}")

    # Validate scan intensity presets
    for mode in ["fast", "normal", "deep"]:
        if mode in config.SCAN_INTENSITY:
            cfg = config.SCAN_INTENSITY[mode]
            for key in ["ports", "timeout", "max_workers", "banner_timeout"]:
                if key in cfg:
                    ok(f"SCAN_INTENSITY['{mode}']['{key}'] present")
                else:
                    fail(f"SCAN_INTENSITY['{mode}']['{key}'] missing")
        else:
            fail(f"SCAN_INTENSITY['{mode}'] missing")

    # Severity order contains expected values
    expected_sevs = {"Critical", "High", "Medium", "Low", "Info", "None"}
    if set(config.SEVERITY_ORDER) == expected_sevs:
        ok("SEVERITY_ORDER contains all expected values")
    else:
        fail(f"SEVERITY_ORDER mismatch: {config.SEVERITY_ORDER}")

    # Risk colors match severity
    for sev in config.SEVERITY_ORDER:
        if sev in config.RISK_COLORS:
            ok(f"RISK_COLORS has '{sev}' color: {config.RISK_COLORS[sev]}")
        else:
            fail(f"RISK_COLORS missing '{sev}'")

# ======================================================================
# 3.  CVE Database Validation
# ======================================================================
log("\n═══════ 3. CVE DATABASE VALIDATION ═══════")

cve_path = PROJECT / "cve_db.csv"
if cve_path.exists():
    ok("cve_db.csv exists")
    with open(cve_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        if len(rows) > 0:
            ok(f"cve_db.csv has {len(rows)} CVE entries")
        else:
            fail("cve_db.csv is empty")

        # Check required columns
        expected_cols = {"cve_id", "service", "version_pattern", "severity", "cvss_score", "description"}
        actual_cols = set(reader.fieldnames or [])
        if expected_cols.issubset(actual_cols):
            ok("cve_db.csv has all required columns")
        else:
            fail(f"Missing columns: {expected_cols - actual_cols}")

        # Validate each row
        valid_severities = {"Critical", "High", "Medium", "Low", "Info"}
        bad_rows = 0
        for row in rows:
            if row.get("severity", "") not in valid_severities:
                bad_rows += 1
        if bad_rows == 0:
            ok("All CVE severity values are valid")
        else:
            fail(f"{bad_rows} row(s) have invalid severity values")
else:
    fail("cve_db.csv not found")

# ======================================================================
# 4.  Scanner Core — Unit Tests
# ======================================================================
log("\n═══════ 4. SCANNER CORE UNIT TESTS ═══════")

sc = imported.get("scanner_core")
if sc:
    # 4a. HostDiscovery._expand_cidr
    hd = sc.HostDiscovery()
    hosts = hd._expand_cidr("192.168.1.0/24")
    if len(hosts) == 254:
        ok("HostDiscovery._expand_cidr('192.168.1.0/24') → 254 hosts")
    else:
        fail(f"expand_cidr returned {len(hosts)} hosts (expected 254)")

    hosts_single = hd._expand_cidr("10.0.0.1")
    if hosts_single == ["10.0.0.1"]:
        ok("HostDiscovery._expand_cidr('10.0.0.1') → single host")
    else:
        fail(f"expand_cidr('10.0.0.1') returned {hosts_single}")

    hosts_small = hd._expand_cidr("10.0.0.0/30")
    if len(hosts_small) == 2:
        ok("HostDiscovery._expand_cidr('10.0.0.0/30') → 2 hosts")
    else:
        fail(f"expand_cidr('/30') returned {len(hosts_small)} hosts")

    # 4b. HostDiscovery._checksum
    test_data = b"\x08\x00\x00\x00\x00\x01\x00\x01NVSping"
    cs = sc.HostDiscovery._checksum(test_data)
    if isinstance(cs, int) and 0 <= cs <= 0xFFFF:
        ok(f"HostDiscovery._checksum → {cs:#06x} (valid 16-bit)")
    else:
        fail(f"Checksum invalid: {cs}")

    # 4c. struct.pack format for ICMP — BUG CHECK
    log("\n  --- ICMP struct.pack format audit ---")
    # The code uses "bbHHh" which is NATIVE byte order and signed types
    # Correct format for ICMP should be "!BBHHH" (network byte order, unsigned)
    import inspect
    icmp_src = inspect.getsource(hd._icmp_ping)
    if "bbHHh" in icmp_src:
        warn("ICMP uses struct.pack('bbHHh') — should be '!BBHHH' for network byte order + unsigned types")
    elif "!BBHHH" in icmp_src:
        ok("ICMP uses correct struct.pack('!BBHHH') format")
    else:
        warn("Could not determine struct.pack format in _icmp_ping")

    # Check OS fingerprinter too
    fp_src = inspect.getsource(sc.OSFingerprinter._get_ttl_socket)
    if "bbHHh" in fp_src:
        warn("OSFingerprinter also uses 'bbHHh' — should be '!BBHHH'")

    # 4d. PortScanner basic construction
    ps = sc.PortScanner()
    ok("PortScanner() instantiated")

    # 4e. ServiceDetector instantiation and probe table
    sd = sc.ServiceDetector()
    ok("ServiceDetector() instantiated")
    if len(sd._PROBES) > 5:
        ok(f"ServiceDetector has {len(sd._PROBES)} port probes defined")
    else:
        warn(f"ServiceDetector only has {len(sd._PROBES)} probes")

    # 4f. OSFingerprinter._ttl_to_os
    osfp = sc.OSFingerprinter()
    os_guess = sc.OSFingerprinter._ttl_to_os(128)
    if "Windows" in os_guess:
        ok(f"TTL 128 → '{os_guess}'")
    else:
        fail(f"TTL 128 should map to Windows, got '{os_guess}'")

    os_guess2 = sc.OSFingerprinter._ttl_to_os(64)
    if "Linux" in os_guess2 or "macOS" in os_guess2:
        ok(f"TTL 64  → '{os_guess2}'")
    else:
        fail(f"TTL 64 should map to Linux/macOS, got '{os_guess2}'")

    os_guess3 = sc.OSFingerprinter._ttl_to_os(254)
    if "Cisco" in os_guess3 or "Solaris" in os_guess3 or "AIX" in os_guess3:
        ok(f"TTL 254 → '{os_guess3}'")
    else:
        fail(f"TTL 254 should map to Cisco/Solaris, got '{os_guess3}'")

    # 4g. VulnMapper
    vm = sc.VulnMapper()
    ok(f"VulnMapper loaded {len(vm._entries)} CVE entries")

    # Lookup test: OpenSSH should match
    results = vm.lookup("OpenSSH", "7.4")
    if len(results) > 0:
        ok(f"VulnMapper.lookup('OpenSSH', '7.4') → {len(results)} CVE(s)")
        for r in results[:3]:
            log(f"      {r['cve_id']} ({r['severity']}) — {r['description'][:60]}")
    else:
        warn("VulnMapper.lookup('OpenSSH', '7.4') returned 0 results")

    # Lookup for SMB
    smb_results = vm.lookup("SMB", "Windows")
    if len(smb_results) > 0:
        ok(f"VulnMapper.lookup('SMB', 'Windows') → {len(smb_results)} CVE(s)")
    else:
        warn("VulnMapper.lookup('SMB', 'Windows') returned 0 results")

    # 4h. compute_risk_level
    risk = sc.compute_risk_level([{"severity": "High"}, {"severity": "Critical"}])
    if risk == "Critical":
        ok("compute_risk_level picks highest: Critical")
    else:
        fail(f"compute_risk_level returned '{risk}' (expected 'Critical')")

    risk_empty = sc.compute_risk_level([])
    if risk_empty == "None":
        ok("compute_risk_level([]) → 'None'")
    else:
        fail(f"compute_risk_level([]) returned '{risk_empty}'")

# ======================================================================
# 5.  Localhost Port Scanning Test (actual network I/O)
# ======================================================================
log("\n═══════ 5. LOCALHOST PORT SCAN TESTS ═══════")

# First, check what ports are actually open on localhost
log("  Probing localhost for common ports ...")
test_ports = [80, 135, 443, 445, 3306, 5432, 8080, 3389, 5000, 8000, 22, 21, 25, 53, 139]
localhost_open = []
for port in test_ports:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            localhost_open.append(port)
    except (OSError, ConnectionRefusedError, socket.timeout):
        pass

if localhost_open:
    ok(f"Localhost open ports detected: {localhost_open}")
else:
    log("  ℹ️  No common ports open on localhost (this is normal)")

# Use PortScanner class
if sc:
    ps = sc.PortScanner()
    scan_result = ps.tcp_connect_scan("127.0.0.1", test_ports, timeout=0.5, max_workers=50)
    if set(scan_result) == set(localhost_open):
        ok(f"PortScanner.tcp_connect_scan matches manual probe: {scan_result}")
    else:
        fail(f"PortScanner returned {scan_result} but manual probe found {localhost_open}")

    # Quick service detection on any open port
    if localhost_open:
        sd = sc.ServiceDetector()
        for port in localhost_open[:3]:
            svc, ver = sd.grab_banner("127.0.0.1", port, timeout=1.0)
            ok(f"ServiceDetector on 127.0.0.1:{port} → service='{svc}', version='{ver[:40]}'")

# ======================================================================
# 6.  Windows Socket API Verification
# ======================================================================
log("\n═══════ 6. WINDOWS SOCKET API VERIFICATION ═══════")

# Check socket constants exist
for attr_name in ["AF_INET", "SOCK_STREAM", "SOCK_RAW", "IPPROTO_ICMP",
                   "IPPROTO_IP", "IP_TTL"]:
    if hasattr(socket, attr_name):
        ok(f"socket.{attr_name} = {getattr(socket, attr_name)}")
    else:
        fail(f"socket.{attr_name} not available")

# Check if we can create a raw socket (needs admin)
try:
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    raw.close()
    ok("Raw ICMP socket creation succeeded (running as Admin)")
except PermissionError:
    warn("Raw ICMP socket needs Admin privileges (expected on non-elevated)")
except OSError as e:
    warn(f"Raw ICMP socket error: {e}")

# Check socket.create_connection works
try:
    # Try to connect to a known public DNS just to verify the API works
    with socket.create_connection(("127.0.0.1", 135), timeout=1.0):
        ok("socket.create_connection to 127.0.0.1:135 succeeded")
except (OSError, ConnectionRefusedError, socket.timeout):
    log("  ℹ️  Port 135 not open — trying socket.create_connection API validation...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.close()
        ok("socket.SOCK_STREAM creation works")
    except Exception as e:
        fail(f"socket.SOCK_STREAM creation failed: {e}")

# Verify struct.pack for ICMP
try:
    header = struct.pack("bbHHh", 8, 0, 0, 1, 1)
    if len(header) == 8:
        ok(f"struct.pack('bbHHh', ...) → {len(header)} bytes (ICMP header size correct)")
    header2 = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    if len(header2) == 8:
        ok(f"struct.pack('!BBHHH', ...) → {len(header2)} bytes (recommended format)")
    # Compare
    if header != header2:
        warn(f"NATIVE vs NETWORK byte order differ: native={header.hex()} vs network={header2.hex()}")
    else:
        ok("Both formats produce identical output on this system")
except Exception as e:
    fail(f"struct.pack test failed: {e}")

# ipaddress module
try:
    net = ipaddress.ip_network("192.168.1.0/24", strict=False)
    ok(f"ipaddress.ip_network works — {net} has {net.num_addresses} addresses")
except Exception as e:
    fail(f"ipaddress module error: {e}")

# ======================================================================
# 7.  PyQt6 Imports & Classes
# ======================================================================
log("\n═══════ 7. PYQT6 / GUI TESTS ═══════")

try:
    from PyQt6.QtCore import QThread, pyqtSignal, QSize, Qt
    ok("PyQt6.QtCore imports (QThread, pyqtSignal, etc.)")
except ImportError as e:
    fail(f"PyQt6.QtCore import: {e}")

try:
    from PyQt6.QtGui import QColor, QFont, QPalette
    ok("PyQt6.QtGui imports (QColor, QFont, etc.)")
except ImportError as e:
    fail(f"PyQt6.QtGui import: {e}")

try:
    from PyQt6.QtWidgets import (
        QApplication, QMainWindow, QTreeWidget, QTextEdit,
        QPushButton, QLineEdit, QProgressBar, QRadioButton,
    )
    ok("PyQt6.QtWidgets imports (QApplication, QMainWindow, etc.)")
except ImportError as e:
    fail(f"PyQt6.QtWidgets import: {e}")

# Validate ScanWorker signals exist
if sc:
    worker_cls = sc.ScanWorker
    expected_signals = [
        "host_discovered", "port_open", "vuln_found",
        "os_detected", "progress_update", "log_message",
        "scan_complete", "error_occurred",
    ]
    for sig in expected_signals:
        if hasattr(worker_cls, sig):
            ok(f"ScanWorker.{sig} signal exists")
        else:
            fail(f"ScanWorker.{sig} signal missing")

# ======================================================================
# 8.  Report Generator Test
# ======================================================================
log("\n═══════ 8. REPORT GENERATOR TESTS ═══════")

iface = imported.get("interface")
if iface and hasattr(iface, "ReportGenerator"):
    # Create mock results
    mock_results = {
        "127.0.0.1": {
            "status": "up",
            "os_guess": "Windows (TTL=128)",
            "ports": {
                80: {"service": "HTTP", "version": "Apache/2.4.58", "cves": [
                    {"cve_id": "CVE-2023-25690", "severity": "Critical", "cvss_score": "9.8",
                     "description": "HTTP request smuggling via mod_proxy"}
                ], "risk": "Critical"},
                22: {"service": "SSH", "version": "OpenSSH 8.2", "cves": [], "risk": "None"},
            }
        }
    }

    rgen = iface.ReportGenerator(mock_results, "127.0.0.1")
    ok("ReportGenerator instantiated with mock data")

    # Test JSON export
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            json_path = rgen.export_json(Path(tmpdir))
            if json_path.exists():
                ok(f"JSON report exported ({json_path.stat().st_size} bytes)")
                with open(json_path, "r") as f:
                    report = json.load(f)
                    if "meta" in report and "results" in report:
                        ok("JSON report has 'meta' and 'results' keys")
                    else:
                        fail("JSON report missing expected keys")
            else:
                fail("JSON report file not created")
        except Exception as e:
            fail(f"JSON export error: {e}")

        # Test PDF export
        try:
            pdf_path = rgen.export_pdf(Path(tmpdir))
            if pdf_path.exists():
                ok(f"PDF report exported ({pdf_path.stat().st_size} bytes)")
            else:
                fail("PDF report file not created")
        except ImportError:
            warn("fpdf2 not installed — PDF export skipped")
        except Exception as e:
            fail(f"PDF export error: {e}")
else:
    fail("ReportGenerator class not found in interface module")

# ======================================================================
# 9.  Interface Classes Exist
# ======================================================================
log("\n═══════ 9. INTERFACE CLASS VALIDATION ═══════")

if iface:
    for cls_name in ["InputPanel", "ResultsTree", "LogPanel", "MainWindow", "ReportGenerator"]:
        if hasattr(iface, cls_name):
            ok(f"interface.{cls_name} class exists")
        else:
            fail(f"interface.{cls_name} class missing")

    # Check constants
    for const in ["COL_IP", "COL_STATUS", "COL_PORTS", "COL_SERVICE", "COL_OS", "COL_RISK",
                   "CCOL_PORT", "CCOL_SERVICE", "CCOL_VERSION", "CCOL_CVES", "CCOL_RISK"]:
        if hasattr(iface, const):
            ok(f"interface.{const} = {getattr(iface, const)}")
        else:
            fail(f"interface.{const} missing")

# ======================================================================
# 10.  Scapy Availability Check
# ======================================================================
log("\n═══════ 10. SCAPY AVAILABILITY CHECK ═══════")

try:
    import scapy
    ok(f"scapy version {scapy.__version__} available")
    from scapy.layers.l2 import ARP, Ether
    ok("scapy.layers.l2 (ARP, Ether) imported")
    from scapy.layers.inet import IP, ICMP
    ok("scapy.layers.inet (IP, ICMP) imported")
    from scapy.sendrecv import srp, sr1
    ok("scapy.sendrecv (srp, sr1) imported")
except ImportError as e:
    warn(f"scapy not available: {e} — ARP discovery will use fallback")

# ======================================================================
# 11.  fpdf2 Availability Check
# ======================================================================
log("\n═══════ 11. FPDF2 AVAILABILITY CHECK ═══════")

try:
    import fpdf
    ok(f"fpdf2 version {fpdf.__version__} available")
except ImportError as e:
    warn(f"fpdf2 not available: {e} — PDF export will fail")

# ======================================================================
# FINAL SUMMARY
# ======================================================================
log("\n" + "═" * 56)
log(f"  RESULTS:  ✅ {PASS} passed  |  ❌ {FAIL} failed  |  ⚠️  {WARN} warnings")
log("═" * 56)

if FAIL == 0:
    log("\n  🎉 ALL TESTS PASSED — Project is functional!")
else:
    log(f"\n  ⚠️  {FAIL} test(s) failed — review issues above")

with open(PROJECT / "test_output.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(LOG) + "\n")
