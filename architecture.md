# NVS — Software Architecture Document

## 1. Overview

NVS (Network Vulnerability Scanner) is a modular, multi-threaded Python application comprised of three core modules and two data files. The GUI and scanning engine are fully decoupled via Qt's signal/slot mechanism, ensuring the interface remains responsive during long-running scans.

---

## 2. Module Structure

```
NVS/
├── interface.py    (GUI layer)       ← Entry point
├── scanner_core.py (Engine layer)   ← QThread worker
├── config.py       (Config layer)   ← Constants & data
├── cve_db.csv      (Data)           ← CVE database
└── requirements.txt
```

### Dependency Flow

```
interface.py
    └─ imports ─→ scanner_core.py
                      └─ imports ─→ config.py
                                       └─ imports ─→ (stdlib only)
    └─ imports ─→ config.py  (RISK_COLORS, APP_NAME, etc.)
```

---

## 3. Signal / Slot Architecture

All scanning happens inside `ScanWorker(QThread)`. It emits Qt signals that are caught by `MainWindow` slots — **no shared mutable state** between threads.

### Signal → Slot Table

| Signal (ScanWorker) | Signature | Connected Slot (MainWindow) | Effect |
|---|---|---|---|
| `host_discovered` | `(dict)` | `_on_host_discovered` | Adds host row to tree, updates info panel |
| `port_open` | `(str, int, str, str)` | `_on_port_open` | Adds port child row to tree |
| `os_detected` | `(str, str)` | `_on_os_detected` | Updates OS column on host row |
| `vuln_found` | `(str, int, list)` | `_on_vuln_found` | Updates CVE cell, colours risk level |
| `progress_update` | `(int)` | `_on_progress` | ProgressBar + % label |
| `log_message` | `(str)` | `LogPanel.append_log` | Timestamped log entry |
| `scan_complete` | `(dict)` | `_on_scan_complete` | Enables Report button, stops timer |
| `error_occurred` | `(str)` | `_on_error` | QMessageBox + log entry |

### Flow Diagram

```
User clicks [▶ Start Scan]
          │
          ▼
  MainWindow._on_scan_clicked()
      creates ScanWorker(target, intensity)
      connects all signals → slots
      calls ScanWorker.start()
          │
          ▼  (background thread)
  ScanWorker.run()
      ├─ Stage 1: HostDiscovery.ping_sweep()
      │       emits: host_discovered, log_message
      │
      ├─ Stage 2: PortScanner.tcp_connect_scan()
      │       emits: log_message, progress_update
      │       (per host, threaded via ThreadPoolExecutor)
      │
      ├─ Stage 3: ServiceDetector.grab_banner()
      │       emits: port_open, log_message
      │
      ├─ Stage 4: OSFingerprinter.fingerprint()
      │       emits: os_detected, log_message
      │
      └─ Stage 5: VulnMapper.lookup()
              emits: vuln_found, log_message
      
      finally: emits scan_complete(results_dict)
          │
          ▼  (Qt event loop picks up signals)
  MainWindow updates UI in main thread (thread-safe via Qt)
```

---

## 4. Class Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        interface.py                              │
│                                                                   │
│  ┌──────────────────────────────────────────────────┐           │
│  │  MainWindow  (QMainWindow)                        │           │
│  │  ─────────────────────────────────────────────    │           │
│  │  - _worker: ScanWorker                            │           │
│  │  - _scan_results: dict                            │           │
│  │  ─────────────────────────────────────────────    │           │
│  │  + _on_host_discovered(dict)                      │           │
│  │  + _on_port_open(host, port, svc, ver)            │           │
│  │  + _on_os_detected(host, os_guess)                │           │
│  │  + _on_vuln_found(host, port, cves)               │           │
│  │  + _on_progress(value)                            │           │
│  │  + _on_scan_complete(results)                     │           │
│  │  + _on_error(message)                             │           │
│  └──────────────────────────────────────────────────┘           │
│         │ contains                                                │
│  ┌──────┴──────┐  ┌───────────┐  ┌───────────┐                  │
│  │ InputPanel  │  │ResultsTree│  │ LogPanel  │                  │
│  │(QWidget)    │  │(QTreeWidget│  │(QTextEdit)│                  │
│  └─────────────┘  └───────────┘  └───────────┘                  │
│                                                                   │
│  ┌──────────────────────────────┐                                │
│  │  ReportGenerator             │                                │
│  │  + export_json(base_dir)     │                                │
│  │  + export_pdf(base_dir)      │                                │
│  └──────────────────────────────┘                                │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                      scanner_core.py                             │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  ScanWorker  (QThread)                                    │   │
│  │  Signals: host_discovered, port_open, vuln_found,        │   │
│  │           os_detected, progress_update, log_message,     │   │
│  │           scan_complete, error_occurred                   │   │
│  │  + run() → _run_pipeline()                               │   │
│  │  + stop()                                                │   │
│  └──────────────────────────────────────────────────────────┘   │
│         │ orchestrates                                            │
│  ┌──────────────┐  ┌─────────────┐  ┌───────────────────────┐  │
│  │HostDiscovery │  │PortScanner  │  │  ServiceDetector      │  │
│  │ping_sweep()  │  │tcp_connect_ │  │  grab_banner()        │  │
│  │_arp_sweep()  │  │scan()       │  │  _parse_banner()      │  │
│  │_socket_sweep │  └─────────────┘  └───────────────────────┘  │
│  └──────────────┘                                                │
│  ┌──────────────────┐  ┌───────────────────────────────────┐   │
│  │ OSFingerprinter  │  │  VulnMapper                       │   │
│  │ fingerprint()    │  │  lookup(service, version)         │   │
│  │ _get_ttl_scapy() │  │  _version_in_range()              │   │
│  │ _get_ttl_socket()│  └───────────────────────────────────┘   │
│  └──────────────────┘                                            │
└─────────────────────────────────────────────────────────────────┘
```

---

## 5. Threading Model

```
Main Thread (Qt Event Loop)
    │
    ├─ QApplication.exec()
    ├─ MainWindow (all UI updates happen here — thread-safe)
    └─ Signal delivery from worker thread (Qt queued connections)

Worker Thread (ScanWorker / QThread)
    │
    ├─ Stage 1: HostDiscovery runs in this thread
    │
    └─ Stage 2: Port scanning spawns ThreadPoolExecutor
                    └─ Up to 200 sub-threads (configurable)
                         Each thread: socket.create_connection()
```

**Thread safety**: ScanWorker only emits Qt signals. Qt automatically delivers cross-thread signals via `Qt.ConnectionType.QueuedConnection`, ensuring all UI updates occur on the main thread.

---

## 6. Data Flow

```
User Input (IP / CIDR / Intensity)
    │
    ▼
HostDiscovery → [ip_list]
    │
    ▼ (for each host)
PortScanner → [open_ports]
    │
    ▼ (for each open port)
ServiceDetector → (service_name, version_string)
    │
    ▼ (for each host)
OSFingerprinter → os_guess_string
    │
    ▼ (for each port)
VulnMapper → [cve_dicts]
    │
    ▼
Results Dict → ReportGenerator → JSON / PDF
```

---

## 7. CVE Database Schema (`cve_db.csv`)

| Column | Type | Description |
|---|---|---|
| `cve_id` | string | CVE identifier (e.g. `CVE-2021-44228`) |
| `service` | string | Service name to match against (e.g. `nginx`) |
| `version_pattern` | string | Version substring or range (e.g. `<1.25.3`) |
| `severity` | enum | `Critical / High / Medium / Low / Info` |
| `cvss_score` | float | CVSS v3 base score |
| `description` | string | Short human-readable description |

**Matching logic** (`VulnMapper.lookup`):
1. Service name: substring match (case-insensitive, bidirectional)
2. Version: substring match; lightweight range parsing for `<X.Y` and `A-B` patterns
3. Conservative: unknown version (`""`) matches all patterns

---

## 8. Risk Level Calculation

`compute_risk_level(cve_list)` returns the **highest** severity from any matched CVE:

```
Critical > High > Medium > Low > Info > None
```

Host-level risk = max severity across all its open ports.
