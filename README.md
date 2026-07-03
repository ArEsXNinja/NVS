# 🛡 NVS — Network Vulnerability Scanner

A comprehensive, multi-threaded Network Vulnerability Scanner with a professional PyQt6 GUI, built entirely in Python.

---

## Features

### 🛡 Tab 1 — Active Scanner
| Feature | Details |
|---|---|
| **Host Discovery** | ARP sweep (Scapy/Npcap) with ICMP + TCP socket fallback |
| **Port Scanning** | Multi-threaded TCP connect scan (fast/normal/deep modes) |
| **Service Detection** | Banner grabbing with 20+ regex patterns |
| **OS Fingerprinting** | TTL + TCP window size heuristics via Scapy |
| **Vuln Mapping** | Cross-reference vs. 60+ real CVEs from `cve_db.csv` |
| **Real-time GUI** | Dark-themed PyQt6, QTreeWidget, live log panel |
| **Reports** | Export to **JSON** or styled **PDF** |

### 📡 Tab 2 — Passive Packet Sniffer (Wireshark-style)
| Feature | Details |
|---|---|
| **Passive capture** | Zero traffic generated — listens only via Scapy `sniff()` |
| **Promiscuous mode** | NIC placed in promiscuous mode by Scapy/Npcap |
| **BPF filter** | Full Berkeley Packet Filter support (`tcp port 80`, `host x.x.x.x`, etc.) |
| **Interface selector** | Auto-populated dropdown of all available NICs |
| **Deep Packet Inspection** | HTTP method/URL, DNS query/response, TLS, ICMP type, ARP, TCP flags |
| **Protocol colour coding** | Wireshark-style row colours (HTTP=green, DNS=blue, ARP=yellow, ICMP=red, TLS=purple) |
| **Packet detail pane** | Layer breakdown + 128-byte hex dump on row click |
| **Live stats** | Real-time packet count and byte total |

---

## Project Structure

```
NVS/
├── interface.py       # PyQt6 GUI — entry point (Active Scanner + Packet Sniffer tabs)
├── scanner_core.py    # Scanning engine: ScanWorker + PacketSniffer QThread workers
├── config.py          # Port lists, modes, patterns, constants
├── cve_db.csv         # Local mock CVE database (~60 entries)
├── requirements.txt
├── architecture.md    # Software architecture document
└── reports/           # Auto-created; scan exports saved here
```

---

## Setup

### 1. Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.10+ | [python.org](https://python.org) |
| **Npcap** (Windows) | Required for ARP discovery, OS fingerprinting, and packet capture |
| Admin / root | Needed for raw socket operations and promiscuous mode |

**Installing Npcap (Windows — required):**
1. Download from [npcap.com](https://npcap.com)
2. During install, check **"Install Npcap in WinPcap API-compatible Mode"**

### 2. Install Python Dependencies

```powershell
# From the NVS directory
pip install -r requirements.txt
```

### 3. Run NVS

```powershell
# Run as Administrator for full functionality
python interface.py
```

---

## Scan Modes (Active Scanner)

| Mode | Ports Scanned | Timeout | Threads |
|---|---|---|---|
| ⚡ Fast | 1–1024 | 0.5s | 200 |
| 🔍 Normal | 1–1024 + ~120 high | 1.0s | 150 |
| 🔬 Deep | 1–65535 | 2.0s | 100 |

---

## Usage

### Active Scanner (Tab 1)
1. Launch `python interface.py` (as Administrator)
2. Enter target: single IP (`192.168.1.1`) or CIDR range (`192.168.1.0/24`)
3. Choose scan intensity
4. Click **▶ Start Scan**
5. Watch real-time results populate in the tree and log
6. After scan completes: **📄 Generate Report** → JSON or PDF

### Packet Sniffer (Tab 2)
1. Click the **📡 Packet Sniffer** tab
2. Select a network interface from the dropdown
3. *(Optional)* Enter a BPF filter expression:
   - `tcp port 80` — HTTP only
   - `host 192.168.1.10` — specific host
   - `udp and port 53` — DNS only
   - *(leave blank to capture all traffic)*
4. Click **▶ Start Capture**
5. Click any packet row to see the layer breakdown and hex dump
6. Click **■ Stop** when done, **🗑 Clear** to reset

---

## Reports

Reports are saved in `NVS/reports/` with timestamp filenames:
- `scan_report_YYYYMMDD_HHMMSS.json`
- `scan_report_YYYYMMDD_HHMMSS.pdf`

---

## Architecture

See [architecture.md](architecture.md) for the full Software Architecture Document including signal/slot diagrams and module interactions.

**Key classes:**

| Class | File | Role |
|---|---|---|
| `ScanWorker` | `scanner_core.py` | Active scan pipeline (QThread) |
| `PacketSniffer` | `scanner_core.py` | Passive capture engine (QThread) |
| `MainWindow` | `interface.py` | Root window with QTabWidget |
| `InputPanel` | `interface.py` | Scanner sidebar controls |
| `ResultsTree` | `interface.py` | Scan results tree view |
| `SnifferPanel` | `interface.py` | Packet capture UI |
| `LogPanel` | `interface.py` | Timestamped activity log |

---

## Legal / Ethics Notice

> This tool is for **authorized security assessments only**.  
> Only scan networks and systems you own or have explicit written permission to test.  
> Unauthorized scanning may violate computer crime laws.  
> The packet sniffer captures **all traffic on a network segment** when in promiscuous mode — use responsibly.

---

## Dependencies

- [PyQt6](https://pypi.org/project/PyQt6/) — GUI framework
- [Scapy](https://scapy.net/) — Packet crafting, ARP/ICMP, and passive capture
- [fpdf2](https://py-fpdf2.readthedocs.io/) — PDF report generation


---

## Project Structure

```
NVS/
├── interface.py       # PyQt6 GUI — entry point
├── scanner_core.py    # All scanning logic + QThread worker
├── config.py          # Port lists, modes, patterns, constants
├── cve_db.csv         # Local mock CVE database (~60 entries)
├── requirements.txt
├── architecture.md    # Software architecture document
└── reports/           # Auto-created; scan exports saved here
```

---

## Setup

### 1. Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.10+ | [python.org](https://python.org) |
| **Npcap** (Windows) | Required for ARP discovery & OS fingerprinting |
| Admin / root | Needed for raw socket operations |

**Installing Npcap (Windows — required):**
1. Download from [npcap.com](https://npcap.com)
2. During install, check **"Install Npcap in WinPcap API-compatible Mode"**

### 2. Install Python Dependencies

```powershell
# From the NVS directory
pip install -r requirements.txt
```

### 3. Run the Scanner

```powershell
# Run as Administrator for full functionality
python interface.py
```

---

## Scan Modes

| Mode | Ports Scanned | Timeout | Threads |
|---|---|---|---|
| ⚡ Fast | 1–1024 | 0.5s | 200 |
| 🔍 Normal | 1–1024 + ~120 high | 1.0s | 150 |
| 🔬 Deep | 1–65535 | 2.0s | 100 |

---

## Usage

1. Launch `python interface.py` (as Administrator)
2. Enter target: single IP (`192.168.1.1`) or CIDR range (`192.168.1.0/24`)
3. Choose scan intensity
4. Click **▶ Start Scan**
5. Watch real-time results populate in the tree and log
6. After scan completes: **📄 Generate Report** → JSON or PDF

---

## Reports

Reports are saved in `NVS/reports/` with timestamp filenames:
- `scan_report_YYYYMMDD_HHMMSS.json`
- `scan_report_YYYYMMDD_HHMMSS.pdf`

---

## Architecture

See [architecture.md](architecture.md) for the full Software Architecture Document including signal/slot diagrams and module interactions.

---

## Legal / Ethics Notice

> This tool is for **authorized security assessments only**.  
> Only scan networks and systems you own or have explicit written permission to test.  
> Unauthorized scanning may violate computer crime laws.

---

## Dependencies

- [PyQt6](https://pypi.org/project/PyQt6/) — GUI framework
- [Scapy](https://scapy.net/) — Packet crafting (ARP, ICMP, OS fingerprinting)
- [fpdf2](https://py-fpdf2.readthedocs.io/) — PDF report generation
