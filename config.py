"""
config.py — NVS Configuration Constants
Port lists, scan intensity modes, service maps, banner patterns,
OS TTL fingerprinting tables, and risk colour definitions.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Port Definitions
# ---------------------------------------------------------------------------

# Common well-known ports (1-1024 covered implicitly by range below)
WELL_KNOWN_PORTS: list[int] = list(range(1, 1025))

# High / common non-standard ports
HIGH_PORTS: list[int] = [
    1433, 1434,   # MS SQL Server
    1521, 1522,   # Oracle DB
    1723,         # PPTP VPN
    1883,         # MQTT
    2049,         # NFS
    2375, 2376,   # Docker
    3000,         # Node/Grafana
    3306, 3307,   # MySQL / MariaDB
    3389,         # RDP
    4444,         # Metasploit default
    4500,         # IKE NAT-T
    5000,         # Flask / UPnP
    5432, 5433,   # PostgreSQL
    5601,         # Kibana
    5672,         # RabbitMQ AMQP
    5900, 5901,   # VNC
    6379,         # Redis
    6443,         # Kubernetes API
    7000, 7001,   # Cassandra / WebLogic
    8000, 8001,   # HTTP alt / Tor
    8080, 8081,   # HTTP proxy / alt
    8443, 8444,   # HTTPS alt
    8888,         # Jupyter
    9000, 9001,   # SonarQube / Tor
    9090, 9091,   # Prometheus / Cockpit
    9200, 9300,   # Elasticsearch
    9418,         # Git daemon
    10000,        # Webmin
    11211,        # Memcached
    15672,        # RabbitMQ management
    27017, 27018, # MongoDB
    50070,        # HDFS NameNode
    61616,        # ActiveMQ
]

TOP_PORTS: list[int] = WELL_KNOWN_PORTS + HIGH_PORTS

# ---------------------------------------------------------------------------
# Service Name Map (port → human-readable name fallback)
# ---------------------------------------------------------------------------
SERVICE_MAP: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 110: "POP3", 111: "RPC", 119: "NNTP",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS",
    138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP",
    161: "SNMP", 162: "SNMP-Trap", 179: "BGP",
    194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD",
    587: "SMTP-SUBMIT", 631: "IPP", 636: "LDAPS",
    873: "rsync", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1434: "MSSQL-UDP", 1521: "Oracle",
    1723: "PPTP", 1883: "MQTT", 2049: "NFS",
    2375: "Docker", 2376: "Docker-TLS", 3000: "HTTP-alt",
    3306: "MySQL", 3389: "RDP", 4444: "Metasploit",
    5000: "HTTP-alt", 5432: "PostgreSQL", 5601: "Kibana",
    5672: "AMQP", 5900: "VNC", 6379: "Redis",
    6443: "Kubernetes-API", 7001: "WebLogic", 8000: "HTTP-alt",
    8080: "HTTP-proxy", 8443: "HTTPS-alt", 8888: "Jupyter",
    9000: "SonarQube", 9200: "Elasticsearch", 9300: "Elasticsearch-TCP",
    9418: "Git", 10000: "Webmin", 11211: "Memcached",
    15672: "RabbitMQ-Mgmt", 27017: "MongoDB", 50070: "HDFS",
    61616: "ActiveMQ",
}

# ---------------------------------------------------------------------------
# Scan Intensity Presets
# ---------------------------------------------------------------------------
SCAN_INTENSITY: dict[str, dict] = {
    "fast": {
        "ports": list(range(1, 1025)),          # Well-known only
        "timeout": 0.5,                          # seconds per port
        "max_workers": 200,                      # thread pool size
        "banner_timeout": 1.0,
    },
    "normal": {
        "ports": TOP_PORTS,                      # Well-known + high
        "timeout": 1.0,
        "max_workers": 150,
        "banner_timeout": 2.0,
    },
    "deep": {
        "ports": list(range(1, 65536)),           # Full range
        "timeout": 2.0,
        "max_workers": 100,
        "banner_timeout": 3.0,
    },
}

# ---------------------------------------------------------------------------
# Banner Grabbing Patterns  (regex applied to raw banner bytes)
# ---------------------------------------------------------------------------
import re

BANNER_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    # (compiled_regex, service_name, version_group_index or empty)
    (re.compile(rb"SSH-(\S+)", re.I), "SSH", "1"),
    (re.compile(rb"OpenSSH[_\s](\S+)", re.I), "OpenSSH", "1"),
    (re.compile(rb"Apache[/\s](\S+)", re.I), "Apache HTTPD", "1"),
    (re.compile(rb"nginx[/\s](\S+)", re.I), "nginx", "1"),
    (re.compile(rb"Microsoft-IIS[/\s](\S+)", re.I), "IIS", "1"),
    (re.compile(rb"vsftpd[/\s](\S+)", re.I), "vsftpd", "1"),
    (re.compile(rb"ProFTPD[/\s](\S+)", re.I), "ProFTPD", "1"),
    (re.compile(rb"FileZilla[/\s](\S+)", re.I), "FileZilla FTP", "1"),
    (re.compile(rb"220[- ].*FTP", re.I), "FTP", ""),
    (re.compile(rb"MySQL", re.I), "MySQL", ""),
    (re.compile(rb"MariaDB", re.I), "MariaDB", ""),
    (re.compile(rb"PostgreSQL", re.I), "PostgreSQL", ""),
    (re.compile(rb"220.*Postfix", re.I), "Postfix SMTP", ""),
    (re.compile(rb"220.*Sendmail", re.I), "Sendmail", ""),
    (re.compile(rb"Exim", re.I), "Exim SMTP", ""),
    (re.compile(rb"ESMTP", re.I), "SMTP", ""),
    (re.compile(rb"RFB (\S+)", re.I), "VNC", "1"),
    (re.compile(rb"Redis", re.I), "Redis", ""),
    (re.compile(rb"\+OK", re.I), "POP3", ""),
    (re.compile(rb"\* OK", re.I), "IMAP", ""),
    (re.compile(rb"Samba", re.I), "Samba SMB", ""),
    (re.compile(rb"SMB", re.I), "SMB", ""),
]

# ---------------------------------------------------------------------------
# OS Fingerprinting — TTL Heuristics
# ---------------------------------------------------------------------------
OS_TTL_MAP: list[tuple[tuple[int, int], str]] = [
    ((1, 64),   "Linux / macOS / FreeBSD (TTL ≤ 64)"),
    ((65, 128), "Windows (TTL ≤ 128)"),
    ((129, 255), "Cisco IOS / Solaris / AIX (TTL > 128)"),
]

OS_WINDOW_HINTS: dict[int, str] = {
    65535: "Windows / BSD",
    8192:  "Windows XP",
    5840:  "Linux 2.4/2.6",
    65392: "Cisco",
    4128:  "Cisco PIX",
}

# ---------------------------------------------------------------------------
# Risk / Severity Colours  (hex strings for Qt stylesheets)
# ---------------------------------------------------------------------------
RISK_COLORS: dict[str, str] = {
    "Critical": "#FF3B3B",
    "High":     "#FF7043",
    "Medium":   "#FFC107",
    "Low":      "#4CAF50",
    "Info":     "#29B6F6",
    "None":     "#9E9E9E",
}

SEVERITY_ORDER: list[str] = ["Critical", "High", "Medium", "Low", "Info", "None"]

# ---------------------------------------------------------------------------
# Dangerous Services — flagged even without CVE matches
# ---------------------------------------------------------------------------
DANGEROUS_SERVICES: dict[str, dict] = {
    "Telnet":       {"risk": "High",   "reason": "Unencrypted remote shell — credentials sent in cleartext"},
    "FTP":          {"risk": "Medium", "reason": "Unencrypted file transfer — credentials sent in cleartext"},
    "TFTP":         {"risk": "Medium", "reason": "Trivial FTP with no authentication"},
    "HTTP":         {"risk": "Low",    "reason": "Unencrypted web traffic — consider HTTPS"},
    "POP3":         {"risk": "Medium", "reason": "Unencrypted mail retrieval — credentials sent in cleartext"},
    "IMAP":         {"risk": "Medium", "reason": "Unencrypted mail access — credentials sent in cleartext"},
    "SNMP":         {"risk": "High",   "reason": "Community string often default 'public' — information disclosure"},
    "RDP":          {"risk": "Medium", "reason": "Remote Desktop exposed — brute-force and BlueKeep target"},
    "VNC":          {"risk": "High",   "reason": "VNC often weakly authenticated — screen access risk"},
    "Metasploit":   {"risk": "Critical", "reason": "Metasploit listener detected — possible active compromise"},
    "Memcached":    {"risk": "High",   "reason": "Memcached often unauthenticated — DDoS amplification risk"},
    "Redis":        {"risk": "High",   "reason": "Redis often unauthenticated — RCE via Lua scripting"},
    "MongoDB":      {"risk": "High",   "reason": "MongoDB often no auth — full database access"},
    "Docker":       {"risk": "Critical", "reason": "Docker API exposed — container escape / host takeover"},
    "Elasticsearch": {"risk": "High",  "reason": "Elasticsearch often unauthenticated — data exposure"},
    "Kubernetes-API": {"risk": "Critical", "reason": "Kubernetes API exposed — cluster takeover risk"},
}

# ---------------------------------------------------------------------------
# Port Categories (for network graph colouring)
# ---------------------------------------------------------------------------
PORT_CATEGORIES: dict[str, list[int]] = {
    "web":        [80, 443, 8000, 8001, 8080, 8081, 8443, 8444, 8888],
    "remote":     [22, 23, 3389, 5900, 5901],
    "database":   [1433, 1434, 1521, 3306, 3307, 5432, 5433, 6379, 9200, 9300, 11211, 27017, 27018],
    "mail":       [25, 110, 143, 465, 587, 993, 995],
    "file":       [21, 69, 139, 445, 873, 2049],
    "dns":        [53],
    "management": [161, 162, 3000, 5601, 9000, 9090, 10000, 15672],
    "messaging":  [1883, 5672, 61616],
    "container":  [2375, 2376, 6443],
}

# ---------------------------------------------------------------------------
# Service Colours (for network graph nodes)
# ---------------------------------------------------------------------------
SERVICE_COLORS: dict[str, str] = {
    "web":        "#56d364",   # green
    "remote":     "#79c0ff",   # blue
    "database":   "#d2a8ff",   # purple
    "mail":       "#ff9bce",   # pink
    "file":       "#e3b341",   # yellow
    "dns":        "#58a6ff",   # bright blue
    "management": "#f0883e",   # orange
    "messaging":  "#39d353",   # bright green
    "container":  "#ff7b72",   # red
    "unknown":    "#8b949e",   # grey
}

# ---------------------------------------------------------------------------
# Report / App Constants
# ---------------------------------------------------------------------------
APP_NAME = "NVS — Network Vulnerability Scanner"
APP_VERSION = "2.0.0"
REPORT_DIR_NAME = "reports"
