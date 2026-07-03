"""
interface.py — NVS PyQt6 GUI
Entry point for the Network Vulnerability Scanner.

Architecture:
  MainWindow → InputPanel, ResultsTree, LogPanel, StatusBar
  ScanWorker (QThread) emits signals → MainWindow slots update the UI.

Run: python interface.py  (as Administrator for full scan capabilities)
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import (
    QSize, Qt, QThread, pyqtSlot,
)
from PyQt6.QtGui import (
    QColor, QFont, QIcon, QPalette, QTextCursor,
)
from PyQt6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QFrame, QGroupBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu,
    QMessageBox, QProgressBar, QPushButton, QRadioButton,
    QSizePolicy, QSplitter, QStatusBar, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
    QGraphicsView, QGraphicsScene, QGraphicsEllipseItem, QGraphicsTextItem, QGraphicsLineItem
)

from config import APP_NAME, APP_VERSION, REPORT_DIR_NAME, RISK_COLORS
from scanner_core import PacketSniffer, ScanWorker, compute_risk_level

# ---------------------------------------------------------------------------
# Global stylesheet — dark cyber-security theme
# ---------------------------------------------------------------------------
DARK_STYLESHEET = """
QApplication, QMainWindow, QWidget {
    background-color: #0b0f15;
    color: #e6edf3;
    font-family: "Segoe UI", "SF Pro Display", Arial, sans-serif;
    font-size: 13px;
}

/* ── Title bar / Toolbar ── */
QMainWindow::title {
    background-color: #121820;
}

/* ── Panels / Frames ── */
QFrame#sidePanel {
    background-color: #121820;
    border-right: 1px solid #2d333b;
}
QFrame#mainPanel {
    background-color: #0b0f15;
}
QGroupBox {
    background-color: rgba(22, 27, 34, 0.6);
    border: 1px solid #30363d;
    border-radius: 8px;
    margin-top: 14px;
    padding: 14px 10px 10px 10px;
    font-weight: 600;
    color: #8b949e;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
    color: #58a6ff;
}

/* ── Inputs ── */
QLineEdit {
    background-color: rgba(13, 17, 23, 0.8);
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 8px 12px;
    color: #e6edf3;
    font-size: 13px;
    selection-background-color: #1f6feb;
}
QLineEdit:focus {
    border: 1px solid #58a6ff;
    background-color: rgba(22, 27, 34, 0.9);
}
QLineEdit::placeholder {
    color: #484f58;
}

/* ── Radio Buttons ── */
QRadioButton {
    color: #c9d1d9;
    spacing: 8px;
    padding: 4px;
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
    border-radius: 8px;
    border: 2px solid #30363d;
    background-color: #0d1117;
}
QRadioButton::indicator:checked {
    border: 5px solid #1f6feb;
    background-color: #ffffff;
}
QRadioButton:hover {
    color: #58a6ff;
}

/* ── Buttons ── */
QPushButton {
    background-color: #21262d;
    color: #c9d1d9;
    border: 1px solid rgba(240, 246, 252, 0.1);
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 500;
    font-size: 13px;
}
QPushButton:hover {
    background-color: #30363d;
    border-color: #8b949e;
    color: #ffffff;
}
QPushButton:pressed {
    background-color: #161b22;
}
QPushButton#scanBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #1f6feb, stop:1 #238636);
    color: #ffffff;
    border: none;
    border-radius: 6px;
    font-weight: bold;
    font-size: 14px;
    padding: 10px 20px;
}
QPushButton#scanBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #388bfd, stop:1 #2ea043);
}
QPushButton#scanBtn:disabled {
    background-color: #21262d;
    color: #484f58;
}
QPushButton#stopBtn {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #da3633, stop:1 #b3261e);
    color: #ffffff;
    border: none;
    border-radius: 6px;
    font-weight: bold;
}
QPushButton#stopBtn:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #f85149, stop:1 #da3633);
}
QPushButton#stopBtn:disabled {
    background-color: #21262d;
    color: #484f58;
}
QPushButton#reportBtn {
    background-color: #238636;
    color: #ffffff;
    border: 1px solid rgba(240, 246, 252, 0.1);
    font-weight: 600;
    font-size: 13px;
    padding: 8px 18px;
    border-radius: 6px;
}
QPushButton#reportBtn:hover {
    background-color: #2ea043;
}
QPushButton#reportBtn:disabled {
    background-color: #21262d;
    color: #484f58;
    border: none;
}

/* ── Tree Widget (Results) ── */
QTreeWidget {
    background-color: rgba(13, 17, 23, 0.5);
    alternate-background-color: rgba(22, 27, 34, 0.5);
    border: 1px solid #30363d;
    border-radius: 8px;
    color: #e6edf3;
    outline: none;
    selection-background-color: rgba(31, 111, 235, 0.2);
    gridline-color: transparent;
}
QTreeWidget::item {
    padding: 6px 4px;
    border-bottom: 1px solid rgba(48, 54, 61, 0.4);
}
QTreeWidget::item:selected {
    background-color: rgba(31, 111, 235, 0.25);
    color: #ffffff;
    border: 1px solid #1f6feb;
}
QTreeWidget::item:hover {
    background-color: rgba(48, 54, 61, 0.3);
}
QHeaderView::section {
    background-color: #121820;
    color: #8b949e;
    border: none;
    border-right: 1px solid #30363d;
    border-bottom: 1px solid #30363d;
    padding: 8px 10px;
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}
QTreeWidget::branch:has-children:!has-siblings:closed,
QTreeWidget::branch:closed:has-children:has-siblings {
    image: none;
}
QTreeWidget::branch:open:has-children:!has-siblings,
QTreeWidget::branch:open:has-children:has-siblings {
    image: none;
}

/* ── Log Panel ── */
QTextEdit#logPanel {
    background-color: rgba(13, 17, 23, 0.6);
    color: #8b949e;
    border: 1px solid #30363d;
    border-radius: 8px;
    font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
    font-size: 12px;
    padding: 8px;
    line-height: 1.4;
}

/* ── Progress Bar ── */
QProgressBar {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 5px;
    height: 10px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:0,
        stop:0 #1f6feb, stop:0.5 #58a6ff, stop:1 #1f6feb
    );
    border-radius: 4px;
}

/* ── Status Bar ── */
QStatusBar {
    background-color: #121820;
    border-top: 1px solid #30363d;
    color: #8b949e;
    font-size: 12px;
    padding: 2px 8px;
}

/* ── Tab Widget ── */
QTabWidget::pane {
    border: 1px solid #30363d;
    border-radius: 0px;
    background-color: #0b0f15;
    border-top: none;
}
QTabBar::tab {
    background-color: #121820;
    color: #8b949e;
    border: 1px solid #30363d;
    border-bottom: none;
    padding: 10px 24px;
    font-size: 13px;
    font-weight: 500;
    min-width: 160px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background-color: #0b0f15;
    color: #ffffff;
    border-top: 3px solid #58a6ff;
}
QTabBar::tab:hover:!selected {
    background-color: #1c2128;
    color: #c9d1d9;
}

/* ── Splitter ── */
QSplitter::handle {
    background-color: #30363d;
    width: 1px;
}

/* ── Scrollbars ── */
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    border-radius: 5px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: rgba(139, 148, 158, 0.4);
    border-radius: 5px;
    min-height: 20px;
}
QScrollBar::handle:vertical:hover {
    background: rgba(139, 148, 158, 0.7);
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    border-radius: 5px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: rgba(139, 148, 158, 0.4);
    border-radius: 5px;
    min-width: 20px;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
}

/* ── Tooltip ── */
QToolTip {
    background-color: #161b22;
    color: #e6edf3;
    border: 1px solid #58a6ff;
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 12px;
}

/* ── Menu ── */
QMenu {
    background-color: rgba(22, 27, 34, 0.95);
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 6px;
    color: #e6edf3;
}
QMenu::item {
    padding: 8px 24px;
    border-radius: 4px;
}
QMenu::item:selected {
    background-color: #1f6feb;
    color: #ffffff;
}
/* ── Vuln Detail Panel ── */
QFrame#vulnDetailPanel {
    background-color: rgba(22, 27, 34, 0.8);
    border: 1px solid #30363d;
    border-radius: 8px;
}
QFrame#riskCard {
    background-color: rgba(22, 27, 34, 0.6);
    border: 1px solid #30363d;
    border-radius: 8px;
}
"""

# ---------------------------------------------------------------------------
# Column indices for the tree
# ---------------------------------------------------------------------------
COL_IP      = 0
COL_STATUS  = 1
COL_PORTS   = 2
COL_SERVICE = 3
COL_OS      = 4
COL_RISK    = 5

# Child columns
CCOL_PORT    = 0
CCOL_SERVICE = 1
CCOL_VERSION = 2
CCOL_CVES    = 3
CCOL_RISK    = 4


# ===========================================================================
# Report Generator
# ===========================================================================
class ReportGenerator:
    """Exports scan results to JSON or PDF."""

    def __init__(self, results: dict, target: str) -> None:
        self.results = results
        self.target = target
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def _ensure_report_dir(self, base: Path) -> Path:
        rdir = base / REPORT_DIR_NAME
        rdir.mkdir(exist_ok=True)
        return rdir

    def export_json(self, base_dir: Path) -> Path:
        """Serialize full results dict to JSON. Returns path."""
        rdir = self._ensure_report_dir(base_dir)
        path = rdir / f"scan_report_{self.timestamp}.json"
        payload = {
            "meta": {
                "tool": "NVS - Network Vulnerability Scanner",
                "version": APP_VERSION,
                "target": self.target,
                "timestamp": datetime.now().isoformat(),
            },
            "results": self.results,
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        return path

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _safe(text: str, maxlen: int = 0) -> str:
        """
        Sanitise a string for fpdf2 output.
        - Replaces common Unicode symbols with ASCII equivalents
        - Strips any remaining non-Latin-1 chars that Arial can't render
        """
        replacements = {
            "\u2264": "<=", "\u2265": ">=", "\u2192": "->",
            "\u2190": "<-", "\u2022": "*",  "\u2013": "-",
            "\u2014": "--", "\u00b7": ".",  "\u03bc": "u",
        }
        for uni, asc in replacements.items():
            text = text.replace(uni, asc)
        # Encode to latin-1, replacing anything still unmappable
        text = text.encode("latin-1", errors="replace").decode("latin-1")
        if maxlen:
            text = text[:maxlen]
        return text

    def export_pdf(self, base_dir: Path) -> Path:
        """
        Generate an enhanced, professional PDF report using fpdf2.
        Uses Arial TTF for full Unicode support (fixes UnicodeEncodeError
        caused by Helvetica's Latin-1 limitation).
        Returns the saved path.
        """
        from fpdf import FPDF  # type: ignore

        rdir = self._ensure_report_dir(base_dir)
        path = rdir / f"scan_report_{self.timestamp}.pdf"

        # ── Font paths ──────────────────────────────────────────────────
        FONTS = r"C:\Windows\Fonts"
        arial        = str(Path(FONTS) / "arial.ttf")
        arial_bold   = str(Path(FONTS) / "arialbd.ttf")
        arial_italic = str(Path(FONTS) / "ariali.ttf")

        # ── Colour palette ───────────────────────────────────────────────
        BG       = (13,  17,  23)
        BG2      = (22,  27,  34)
        BG3      = (33,  38,  45)
        ACCENT   = (88,  166, 255)
        MUTED    = (139, 148, 158)
        FG       = (230, 237, 243)
        WHITE    = (255, 255, 255)
        SEV: dict[str, tuple] = {
            "Critical": (255, 59,  59 ),
            "High":     (255, 112, 67 ),
            "Medium":   (255, 193, 7  ),
            "Low":      (76,  175, 80 ),
            "Info":     (41,  182, 246),
            "None":     (158, 158, 158),
        }

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=18)
        pdf.set_margins(0, 0, 0)

        # Register Unicode-capable fonts
        pdf.add_font("Arial",      "",  arial,        uni=True)
        pdf.add_font("Arial",      "B", arial_bold,   uni=True)
        pdf.add_font("Arial",      "I", arial_italic, uni=True)

        # ── Helper lambdas ───────────────────────────────────────────────
        def bg(r, g, b):
            pdf.set_fill_color(r, g, b)

        def fg(r, g, b):
            pdf.set_text_color(r, g, b)

        def font(style="", size=10):
            pdf.set_font("Arial", style, size)

        def fill_page():
            """Dark background for a new page."""
            bg(*BG)
            pdf.rect(0, 0, pdf.w, pdf.h, "F")

        def section_bar(label: str):
            """Full-width section divider bar."""
            pdf.set_x(0)
            bg(*BG2)
            pdf.rect(0, pdf.get_y(), pdf.w, 9, "F")
            pdf.set_x(14)
            font("B", 9)
            fg(*ACCENT)
            pdf.cell(0, 9, label.upper(), new_x="LMARGIN", new_y="NEXT")

        def risk_badge(risk: str, x: float, y: float, w: float = 28, h: float = 6):
            """Coloured filled badge for a risk level."""
            r, g, b = SEV.get(risk, SEV["None"])
            bg(r, g, b)
            pdf.rect(x, y, w, h, "F")
            fg(*WHITE)
            font("B", 7)
            pdf.set_xy(x, y)
            pdf.cell(w, h, risk, align="C")

        # ── Aggregate stats ──────────────────────────────────────────────
        hosts      = list(self.results.keys())
        total_ports = sum(len(v.get("ports", {})) for v in self.results.values())
        all_cves: list[dict] = []
        for v in self.results.values():
            for pdata in v.get("ports", {}).values():
                all_cves.extend(pdata.get("cves", []))
        total_cves = len(all_cves)

        risk_counts: dict[str, int] = {s: 0 for s in SEV}
        for v in self.results.values():
            for pdata in v.get("ports", {}).values():
                r = pdata.get("risk", "None")
                risk_counts[r] = risk_counts.get(r, 0) + 1

        # ────────────────────────────────────────────────────────────────
        # PAGE 1 — COVER
        # ────────────────────────────────────────────────────────────────
        pdf.add_page()
        fill_page()

        # Top accent stripe
        bg(*ACCENT)
        pdf.rect(0, 0, pdf.w, 4, "F")

        # Shield icon area
        pdf.ln(18)
        bg(*BG2)
        shield_x = (pdf.w - 40) / 2
        pdf.rect(shield_x, pdf.get_y(), 40, 40, "F")
        fg(*ACCENT)
        font("B", 28)
        pdf.set_xy(shield_x, pdf.get_y() + 8)
        pdf.cell(40, 24, "NVS", align="C")
        pdf.ln(48)

        # Title block
        fg(*FG)
        font("B", 22)
        pdf.cell(0, 12, "Network Vulnerability Scanner", align="C",
                 new_x="LMARGIN", new_y="NEXT")
        fg(*MUTED)
        font("", 12)
        pdf.cell(0, 7, "Confidential Security Assessment Report", align="C",
                 new_x="LMARGIN", new_y="NEXT")
        pdf.ln(4)

        # Meta info
        font("", 10)
        fg(*MUTED)
        pdf.cell(0, 6,
                 f"Target: {self._safe(self.target)}   |   "
                 f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                 align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(12)

        # ── Stats cards ──
        card_labels = [
            ("Hosts", str(len(hosts)), ACCENT),
            ("Open Ports", str(total_ports), (76, 175, 80)),
            ("CVEs Found", str(total_cves),
             SEV["Critical"] if total_cves else SEV["None"]),
        ]
        card_w  = 48
        card_h  = 26
        gap     = 8
        total_w = len(card_labels) * card_w + (len(card_labels) - 1) * gap
        cx = (pdf.w - total_w) / 2

        for lbl, val, clr in card_labels:
            bg(*BG2)
            pdf.rect(cx, pdf.get_y(), card_w, card_h, "F")
            # Accent top border
            bg(*clr)
            pdf.rect(cx, pdf.get_y(), card_w, 2, "F")
            fg(*clr)
            font("B", 18)
            pdf.set_xy(cx, pdf.get_y() + 4)
            pdf.cell(card_w, 10, val, align="C")
            fg(*MUTED)
            font("", 8)
            pdf.set_xy(cx, pdf.get_y() + 10)
            pdf.cell(card_w, 8, lbl.upper(), align="C")
            cx += card_w + gap

        pdf.ln(card_h + 10)

        # ── Risk distribution bar ──
        if any(risk_counts.values()):
            section_bar("Risk Distribution")
            pdf.ln(3)
            bar_x   = 18
            bar_y   = pdf.get_y()
            bar_h   = 10
            bar_max = pdf.w - 36
            total_risk = sum(risk_counts.values()) or 1

            x_off = bar_x
            for sev_name in ["Critical", "High", "Medium", "Low", "Info", "None"]:
                cnt = risk_counts.get(sev_name, 0)
                if cnt == 0:
                    continue
                seg_w = (cnt / total_risk) * bar_max
                r, g, b = SEV[sev_name]
                bg(r, g, b)
                pdf.rect(x_off, bar_y, seg_w, bar_h, "F")
                x_off += seg_w
            pdf.ln(bar_h + 4)

            # Legend
            lx = bar_x
            for sev_name in ["Critical", "High", "Medium", "Low", "Info", "None"]:
                cnt = risk_counts.get(sev_name, 0)
                if cnt == 0:
                    continue
                r, g, b = SEV[sev_name]
                bg(r, g, b)
                pdf.rect(lx, pdf.get_y(), 6, 4, "F")
                fg(*MUTED)
                font("", 7)
                pdf.set_xy(lx + 7, pdf.get_y())
                pdf.cell(28, 4, f"{sev_name} ({cnt})")
                lx += 38
                if lx > pdf.w - 36:
                    pdf.ln(6)
                    lx = bar_x
            pdf.ln(8)

        # Bottom accent stripe
        bg(*ACCENT)
        pdf.rect(0, pdf.h - 4, pdf.w, 4, "F")

        # ────────────────────────────────────────────────────────────────
        # PER-HOST PAGES
        # ────────────────────────────────────────────────────────────────
        for host, data in self.results.items():
            pdf.add_page()
            fill_page()
            bg(*ACCENT)
            pdf.rect(0, 0, pdf.w, 4, "F")
            pdf.ln(8)

            # Host header
            bg(*BG2)
            pdf.rect(0, pdf.get_y(), pdf.w, 18, "F")
            fg(*ACCENT)
            font("B", 15)
            pdf.set_x(14)
            pdf.cell(0, 18, f"Host: {self._safe(host)}", new_x="LMARGIN", new_y="NEXT")

            # OS / status row
            pdf.set_x(14)
            font("", 9)
            fg(*MUTED)
            os_str = self._safe(data.get("os_guess", "Unknown"), 80)
            pdf.cell(0, 6, f"OS: {os_str}   |   Status: {data.get('status','up').upper()}",
                     new_x="LMARGIN", new_y="NEXT")
            pdf.ln(4)

            ports = data.get("ports", {})
            if not ports:
                pdf.set_x(14)
                fg(*MUTED)
                font("I", 10)
                pdf.cell(0, 8, "No open ports found.", new_x="LMARGIN", new_y="NEXT")
            else:
                # ── Port summary table ──────────────────────────────────
                section_bar("Open Ports")
                pdf.ln(2)

                # Table column widths (total ~182 mm)
                col_w = {"port": 20, "svc": 36, "ver": 58, "risk": 26, "cves": 42}
                headers = ["Port", "Service", "Version/Banner", "Risk", "CVE IDs"]
                widths  = list(col_w.values())

                # Header row
                pdf.set_x(14)
                bg(*BG3)
                for cell_h in [8] * len(headers):
                    pass  # just to satisfy iteration
                pdf.set_fill_color(*BG3)
                font("B", 8)
                fg(*MUTED)
                for hdr_txt, w in zip(headers, widths):
                    pdf.cell(w, 7, hdr_txt, border=0, fill=True,
                             align="C" if hdr_txt in ("Port","Risk") else "L")
                pdf.ln()

                # Separator line
                pdf.set_x(14)
                pdf.set_draw_color(*BG3)
                pdf.set_line_width(0.3)
                pdf.line(14, pdf.get_y(), 14 + sum(widths), pdf.get_y())
                pdf.ln(1)

                for port_key, pdata in sorted(ports.items(),
                                               key=lambda kv: int(kv[0])):
                    risk  = pdata.get("risk", "None")
                    svc   = self._safe(pdata.get("service", "Unknown"), 22)
                    ver   = self._safe(pdata.get("version", ""), 35)
                    cves  = pdata.get("cves", [])
                    cve_ids = ", ".join(c["cve_id"] for c in cves)
                    cve_ids = self._safe(cve_ids, 38)

                    row_bg = (18, 23, 30) if int(str(port_key)) % 2 == 0 else BG
                    bg(*row_bg)
                    font("", 8)
                    fg(*FG)
                    pdf.set_x(14)

                    # Port cell
                    pdf.cell(widths[0], 7, f"{port_key}/tcp", fill=True, align="C")
                    # Service cell
                    pdf.cell(widths[1], 7, svc,  fill=True)
                    # Version cell
                    pdf.cell(widths[2], 7, ver,  fill=True)

                    # Risk badge cell (colour text only)
                    r, g, b = SEV.get(risk, SEV["None"])
                    fg(r, g, b)
                    font("B", 8)
                    pdf.cell(widths[3], 7, risk, fill=True, align="C")

                    # CVE IDs cell
                    fg(*MUTED)
                    font("", 7)
                    pdf.cell(widths[4], 7, cve_ids or "-", fill=True)
                    pdf.ln()

                pdf.ln(4)

                # ── CVE Detail section ──────────────────────────────────
                host_cves = [
                    (port_key, pdata.get("service",""), cve)
                    for port_key, pdata in ports.items()
                    for cve in pdata.get("cves", [])
                ]
                if host_cves:
                    section_bar(f"CVE Details ({len(host_cves)} findings)")
                    pdf.ln(3)

                    for port_key, svc_name, cve in host_cves:
                        if pdf.get_y() > pdf.h - 40:
                            pdf.add_page()
                            fill_page()
                            bg(*ACCENT)
                            pdf.rect(0, 0, pdf.w, 4, "F")
                            pdf.ln(8)

                        risk_sev = cve.get("severity", "None")
                        r, g, b  = SEV.get(risk_sev, SEV["None"])
                        cvss     = cve.get("cvss_score", "N/A")
                        cve_id   = self._safe(cve.get("cve_id", ""))
                        desc     = self._safe(cve.get("description", ""), 160)

                        # CVE ID row
                        pdf.set_x(14)
                        bg(*BG2)
                        pdf.rect(14, pdf.get_y(), sum(widths), 7, "F")

                        # Risk badge inline
                        badge_y = pdf.get_y()
                        badge_x = 14
                        risk_badge(risk_sev, badge_x, badge_y, 26, 6)

                        fg(*FG)
                        font("B", 9)
                        pdf.set_xy(badge_x + 28, badge_y)
                        pdf.cell(60, 6, cve_id)

                        fg(*MUTED)
                        font("", 8)
                        pdf.set_xy(badge_x + 90, badge_y)
                        pdf.cell(40, 6, f"CVSS: {cvss}")

                        fg(*MUTED)
                        font("I", 8)
                        pdf.set_xy(badge_x + 130, badge_y)
                        pdf.cell(60, 6, f"Port {port_key} / {self._safe(svc_name,16)}")
                        pdf.ln(7)

                        # Description
                        pdf.set_x(18)
                        fg(*MUTED)
                        font("", 8)
                        pdf.multi_cell(sum(widths) - 4, 5, desc,
                                       new_x="LMARGIN", new_y="NEXT")
                        pdf.ln(2)

            # Page footer
            bg(*ACCENT)
            pdf.rect(0, pdf.h - 4, pdf.w, 4, "F")

        # ── Final summary page ───────────────────────────────────────────
        if total_cves > 0:
            pdf.add_page()
            fill_page()
            bg(*ACCENT)
            pdf.rect(0, 0, pdf.w, 4, "F")
            pdf.ln(8)

            section_bar("Executive Summary — All CVEs")
            pdf.ln(3)

            col_cve  = 40
            col_sev  = 22
            col_cvss = 18
            col_host = 32
            col_port = 22
            col_desc = pdf.w - 14 - col_cve - col_sev - col_cvss - col_host - col_port - 14

            # Header
            pdf.set_x(14)
            bg(*BG3)
            font("B", 8)
            fg(*MUTED)
            for txt, w in [("CVE ID", col_cve), ("Severity", col_sev),
                           ("CVSS", col_cvss), ("Host", col_host),
                           ("Port", col_port), ("Description", col_desc)]:
                pdf.cell(w, 6, txt, fill=True,
                         align="C" if txt in ("CVSS", "Port") else "L")
            pdf.ln()

            row_idx = 0
            for host, data in self.results.items():
                for port_key, pdata in data.get("ports", {}).items():
                    for cve in pdata.get("cves", []):
                        if pdf.get_y() > pdf.h - 20:
                            pdf.add_page()
                            fill_page()
                            bg(*ACCENT)
                            pdf.rect(0, 0, pdf.w, 4, "F")
                            pdf.ln(8)

                        row_bg = (18, 23, 30) if row_idx % 2 == 0 else BG
                        bg(*row_bg)
                        sev = cve.get("severity", "None")
                        r, g, b = SEV.get(sev, SEV["None"])

                        pdf.set_x(14)
                        font("B", 7)
                        fg(*FG)
                        pdf.cell(col_cve,  6, self._safe(cve.get("cve_id",""),38), fill=True)
                        fg(r, g, b)
                        pdf.cell(col_sev,  6, sev, fill=True, align="C")
                        fg(*MUTED)
                        font("", 7)
                        pdf.cell(col_cvss, 6, str(cve.get("cvss_score","N/A")), fill=True, align="C")
                        fg(*FG)
                        pdf.cell(col_host, 6, self._safe(host, 22), fill=True)
                        fg(*MUTED)
                        pdf.cell(col_port, 6, str(port_key), fill=True, align="C")
                        fg(*MUTED)
                        desc_short = self._safe(cve.get("description",""), int(col_desc * 1.8))
                        pdf.cell(col_desc, 6, desc_short, fill=True)
                        pdf.ln()
                        row_idx += 1

            bg(*ACCENT)
            pdf.rect(0, pdf.h - 4, pdf.w, 4, "F")

        pdf.output(str(path))
        return path




# ===========================================================================
# Input Panel (left sidebar)
# ===========================================================================
class InputPanel(QWidget):
    """Left sidebar: target IP, intensity selection, scan/stop buttons."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(16)

        # ── Target ──
        target_group = QGroupBox("Target")
        tg_layout = QVBoxLayout(target_group)
        tg_layout.setSpacing(8)

        self.target_label = QLabel("IP Address or CIDR Range:")
        self.target_label.setStyleSheet("color: #8b949e; font-size: 11px;")
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("e.g. 192.168.1.0/24")
        self.target_input.setToolTip("Enter a single IP or CIDR range (e.g. 10.0.0.0/24)")
        self.target_input.setText("127.0.0.1")

        tg_layout.addWidget(self.target_label)
        tg_layout.addWidget(self.target_input)
        layout.addWidget(target_group)

        # ── Intensity ──
        intensity_group = QGroupBox("Scan Intensity")
        ig_layout = QVBoxLayout(intensity_group)
        ig_layout.setSpacing(6)

        self.radio_fast = QRadioButton("⚡ Fast   (ports 1–1024, 0.5s)")
        self.radio_normal = QRadioButton("🔍 Normal  (+ high ports, 1s)")
        self.radio_deep = QRadioButton("🔬 Deep    (all 65535, 2s)")
        self.radio_normal.setChecked(True)

        self.radio_fast.setToolTip("Scans ports 1-1024 with 0.5s timeout")
        self.radio_normal.setToolTip("Scans common high ports too, 1s timeout")
        self.radio_deep.setToolTip("Full port range scan (slow, thorough)")

        ig_layout.addWidget(self.radio_fast)
        ig_layout.addWidget(self.radio_normal)
        ig_layout.addWidget(self.radio_deep)
        layout.addWidget(intensity_group)

        # ── Action buttons ──
        btn_group = QGroupBox("Actions")
        bg_layout = QVBoxLayout(btn_group)
        bg_layout.setSpacing(8)

        self.scan_btn = QPushButton("▶  Start Scan")
        self.scan_btn.setObjectName("scanBtn")
        self.scan_btn.setMinimumHeight(42)
        self.scan_btn.setToolTip("Begin scanning the target")

        self.stop_btn = QPushButton("■  Stop Scan")
        self.stop_btn.setObjectName("stopBtn")
        self.stop_btn.setMinimumHeight(36)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setToolTip("Abort the current scan")

        bg_layout.addWidget(self.scan_btn)
        bg_layout.addWidget(self.stop_btn)
        layout.addWidget(btn_group)

        # ── Info labels ──
        info_group = QGroupBox("Scan Info")
        info_layout = QVBoxLayout(info_group)
        info_layout.setSpacing(4)

        self.info_hosts_label = QLabel("Hosts found: —")
        self.info_ports_label = QLabel("Open ports: —")
        self.info_cves_label  = QLabel("CVEs matched: —")
        self.info_time_label  = QLabel("Elapsed: —")

        for lbl in (self.info_hosts_label, self.info_ports_label,
                    self.info_cves_label, self.info_time_label):
            lbl.setStyleSheet("color: #8b949e; font-size: 12px; padding: 1px 0;")
            info_layout.addWidget(lbl)

        layout.addWidget(info_group)
        layout.addStretch()

        # ── Admin note ──
        note = QLabel(
            "ℹ️  Run as Administrator\n"
            "for ARP discovery &\n"
            "OS fingerprinting."
        )
        note.setStyleSheet(
            "color: #484f58; font-size: 11px; "
            "background:#161b22; border-radius:4px; padding:6px;"
        )
        note.setWordWrap(True)
        layout.addWidget(note)

    @property
    def target(self) -> str:
        return self.target_input.text().strip()

    @property
    def intensity(self) -> str:
        if self.radio_fast.isChecked():
            return "fast"
        if self.radio_deep.isChecked():
            return "deep"
        return "normal"

    def set_scanning(self, scanning: bool) -> None:
        self.scan_btn.setEnabled(not scanning)
        self.stop_btn.setEnabled(scanning)
        self.target_input.setEnabled(not scanning)
        self.radio_fast.setEnabled(not scanning)
        self.radio_normal.setEnabled(not scanning)
        self.radio_deep.setEnabled(not scanning)


# ===========================================================================
# Results Tree Widget
# ===========================================================================
class ResultsTree(QTreeWidget):
    """QTreeWidget displaying hosts as top-level items, ports as children."""

    HEADERS = ["IP Address", "Status", "Ports", "Service", "OS Estimate", "Risk"]

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setColumnCount(len(self.HEADERS))
        self.setHeaderLabels(self.HEADERS)
        self.setAlternatingRowColors(True)
        self.setAnimated(True)
        self.setUniformRowHeights(False)
        self.setSortingEnabled(False)
        self.setExpandsOnDoubleClick(True)
        self.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        self.setIndentation(24)

        # Column widths
        hdr = self.header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(COL_IP,      QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(COL_STATUS,  QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(COL_PORTS,   QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(COL_SERVICE, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(COL_OS,      QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(COL_RISK,    QHeaderView.ResizeMode.ResizeToContents)

        # Map: host_ip → QTreeWidgetItem
        self._host_items: dict[str, QTreeWidgetItem] = {}
        # Map: (host_ip, port) → QTreeWidgetItem
        self._port_items: dict[tuple, QTreeWidgetItem] = {}

    def clear_results(self) -> None:
        self.clear()
        self._host_items.clear()
        self._port_items.clear()

    def add_host(self, ip: str, status: str = "up", os_guess: str = "") -> QTreeWidgetItem:
        """Add or return a top-level host row."""
        if ip in self._host_items:
            return self._host_items[ip]
        item = QTreeWidgetItem(self)
        item.setText(COL_IP, ip)
        item.setText(COL_STATUS, "● " + status)
        item.setText(COL_PORTS, "scanning…")
        item.setText(COL_SERVICE, "")
        item.setText(COL_OS, os_guess)
        item.setText(COL_RISK, "—")
        item.setForeground(COL_STATUS, QColor("#3fb950"))
        item.setFont(COL_IP, QFont("Segoe UI", 12, QFont.Weight.Bold))
        self._host_items[ip] = item
        self.expandItem(item)
        return item

    def update_host_os(self, ip: str, os_guess: str) -> None:
        item = self._host_items.get(ip)
        if item:
            item.setText(COL_OS, os_guess)

    def add_port(
        self,
        host: str,
        port: int,
        service: str,
        version: str,
    ) -> QTreeWidgetItem:
        """Add a child row under the host for an open port."""
        host_item = self._host_items.get(host)
        if not host_item:
            host_item = self.add_host(host)

        child = QTreeWidgetItem(host_item)
        child.setText(CCOL_PORT, f"  {port}/tcp")
        child.setText(CCOL_SERVICE, service)
        child.setText(CCOL_VERSION, version)
        child.setText(CCOL_CVES, "checking…")
        child.setText(CCOL_RISK, "—")
        child.setForeground(CCOL_PORT, QColor("#8b949e"))

        self._port_items[(host, port)] = child

        # Update host open port count
        count = host_item.childCount()
        host_item.setText(COL_PORTS, f"{count} open")
        host_item.setText(COL_SERVICE, service if count == 1 else "Multiple")
        return child

    def update_port_vulns(
        self,
        host: str,
        port: int,
        cve_list: list[dict],
    ) -> None:
        """Update a port row with CVE info and colour the risk cell."""
        item = self._port_items.get((host, port))
        if not item:
            return
        risk = compute_risk_level(cve_list)
        cve_ids = ", ".join(c["cve_id"] for c in cve_list) if cve_list else "None"
        item.setText(CCOL_CVES, cve_ids[:80])
        item.setText(CCOL_RISK, risk)

        item.setData(0, Qt.ItemDataRole.UserRole, {
            "type": "port",
            "host": host,
            "port": port,
            "cves": cve_list
        })

        color_hex = RISK_COLORS.get(risk, "#9E9E9E")
        color = QColor(color_hex)
        item.setForeground(CCOL_RISK, color)

        # Bubble up to host row
        host_item = self._host_items.get(host)
        if host_item:
            self._update_host_risk(host, host_item)

    def _update_host_risk(self, host: str, host_item: QTreeWidgetItem) -> None:
        """Set host-level risk to the highest child risk."""
        from config import SEVERITY_ORDER
        all_risks = []
        for i in range(host_item.childCount()):
            child = host_item.child(i)
            all_risks.append(child.text(CCOL_RISK))
        for sev in SEVERITY_ORDER:
            if sev in all_risks:
                color = QColor(RISK_COLORS.get(sev, "#9E9E9E"))
                host_item.setText(COL_RISK, sev)
                host_item.setForeground(COL_RISK, color)
                # Bold critical/high
                if sev in ("Critical", "High"):
                    f = host_item.font(COL_RISK)
                    f.setBold(True)
                    host_item.setFont(COL_RISK, f)
                return


# ===========================================================================
# Log Panel
# ===========================================================================
class LogPanel(QTextEdit):
    """Read-only timestamped log with colour-coded levels."""

    _LEVEL_COLORS = {
        "ERROR":   "#ff7b72",
        "WARN":    "#e3b341",
        "INFO":    "#8b949e",
        "SUCCESS": "#3fb950",
    }

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("logPanel")
        self.setReadOnly(True)
        self.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.document().setMaximumBlockCount(5000)

    def append_log(self, message: str, level: str = "INFO") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        color = self._LEVEL_COLORS.get(level, "#8b949e")

        # Detect level from message content
        msg_lower = message.lower()
        if "error" in msg_lower or "fail" in msg_lower:
            color = self._LEVEL_COLORS["ERROR"]
        elif "warn" in msg_lower:
            color = self._LEVEL_COLORS["WARN"]
        elif "found" in msg_lower or "open" in msg_lower or "complete" in msg_lower:
            color = self._LEVEL_COLORS["SUCCESS"]

        html = (
            f'<span style="color:#484f58">[{ts}]</span> '
            f'<span style="color:{color}">{message}</span>'
        )
        self.append(html)
        # Auto-scroll to bottom
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.setTextCursor(cursor)


# ---------------------------------------------------------------------------
# Extra stylesheet — Sniffer tab additions
# ---------------------------------------------------------------------------
SNIFFER_EXTRA_STYLE = """
QTabWidget::pane {
    border: 1px solid #30363d;
    background-color: #0d1117;
}
QTabBar::tab {
    background-color: #161b22;
    color: #8b949e;
    border: 1px solid #30363d;
    border-bottom: none;
    padding: 8px 22px;
    font-size: 13px;
    font-weight: 500;
    min-width: 160px;
}
QTabBar::tab:selected {
    background-color: #0d1117;
    color: #e6edf3;
    border-top: 2px solid #58a6ff;
}
QTabBar::tab:hover:!selected {
    background-color: #21262d;
    color: #c9d1d9;
}
QTableWidget {
    background-color: #0d1117;
    alternate-background-color: #0f1419;
    border: 1px solid #30363d;
    border-radius: 6px;
    color: #e6edf3;
    outline: none;
    gridline-color: #21262d;
    selection-background-color: #1f3a5f;
    font-size: 12px;
    font-family: "Cascadia Code", "Consolas", monospace;
}
QTableWidget::item {
    padding: 4px 8px;
    border-bottom: 1px solid #161b22;
}
QTableWidget::item:selected {
    background-color: #1f3a5f;
    color: #ffffff;
}
QComboBox {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px 10px;
    color: #e6edf3;
    font-size: 12px;
    min-width: 180px;
}
QComboBox:focus {
    border: 1px solid #58a6ff;
}
QComboBox::drop-down {
    border: none;
    width: 20px;
}
QComboBox QAbstractItemView {
    background-color: #161b22;
    border: 1px solid #30363d;
    color: #e6edf3;
    selection-background-color: #1f6feb;
}
"""

# Protocol → row background colour (dark-theme Wireshark palette)
_PROTO_COLORS: dict[str, str] = {
    "HTTP":  "#0e2a0e",
    "DNS":   "#0e1a2e",
    "ARP":   "#2a2a0a",
    "ICMP":  "#2a0e0e",
    "TLS":   "#1a0e2a",
    "UDP":   "#0e1e1a",
    "TCP":   "#0d1117",
    "L2":    "#1a1a1a",
}


# ===========================================================================
# Packet Sniffer Panel
# ===========================================================================
class SnifferPanel(QWidget):
    """
    Wireshark-inspired passive capture UI.

    Layout:
      ┌─────────────────────────────────────────────────────┐
      │  [Interface ▾]  [BPF filter……]  [▶ Start] [■ Stop] │  ← control bar
      ├─────────────────────────────────────────────────────┤
      │  #  │ Time │ Source │ Destination │ Proto │ Len │ Info│  ← packet table
      │  …  │  …   │   …    │      …      │   …   │  …  │  … │
      ├─────────────────────────────────────────────────────┤
      │  Layer breakdown + hex dump (selected packet)        │  ← detail pane
      ├─────────────────────────────────────────────────────┤
      │  Packets: 0   Bytes: 0   [status text]     [Clear]  │  ← status bar
      └─────────────────────────────────────────────────────┘
    """

    _TABLE_HEADERS = ["#", "Time (s)", "Source", "Destination",
                      "Protocol", "Length", "Info"]

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._sniffer: Optional[PacketSniffer] = None
        self._packet_store: list[dict] = []   # all captured packets
        self._build_ui()

    # ── UI Construction ──────────────────────────────────────────────────
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 8)
        root.setSpacing(8)

        # ── Control bar ──
        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)

        iface_lbl = QLabel("Interface:")
        iface_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        ctrl.addWidget(iface_lbl)

        self._iface_combo = QComboBox()
        self._iface_combo.setToolTip(
            "Select the NIC to capture on.\n"
            "Leave blank to use the default interface."
        )
        self._populate_interfaces()
        ctrl.addWidget(self._iface_combo)

        filter_lbl = QLabel("BPF Filter:")
        filter_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        ctrl.addWidget(filter_lbl)

        self._filter_input = QLineEdit()
        self._filter_input.setPlaceholderText(
            "e.g. tcp port 80   |   host 10.0.0.1   |   udp and port 53"
        )
        self._filter_input.setToolTip(
            "Berkeley Packet Filter (BPF) expression — same syntax as Wireshark.\n"
            "Leave empty to capture all traffic."
        )
        ctrl.addWidget(self._filter_input, stretch=1)

        self._start_btn = QPushButton("▶  Start Capture")
        self._start_btn.setObjectName("scanBtn")
        self._start_btn.setFixedHeight(36)
        self._start_btn.setToolTip("Begin passive packet capture")
        self._start_btn.clicked.connect(self._on_start)
        ctrl.addWidget(self._start_btn)

        self._stop_btn = QPushButton("■  Stop")
        self._stop_btn.setObjectName("stopBtn")
        self._stop_btn.setFixedHeight(36)
        self._stop_btn.setEnabled(False)
        self._stop_btn.setToolTip("Stop the capture")
        self._stop_btn.clicked.connect(self._on_stop)
        ctrl.addWidget(self._stop_btn)

        root.addLayout(ctrl)

        # ── Packet table ──
        self._table = QTableWidget(0, len(self._TABLE_HEADERS))
        self._table.setHorizontalHeaderLabels(self._TABLE_HEADERS)
        self._table.setAlternatingRowColors(False)   # we colour manually
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setShowGrid(False)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(22)
        self._table.setSortingEnabled(False)

        hdr = self._table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)  # #
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)  # time
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)  # src
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)  # dst
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)  # proto
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)  # len
        hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)           # info

        self._table.itemSelectionChanged.connect(self._on_row_selected)
        root.addWidget(self._table, stretch=3)

        # ── Detail / hex pane ──
        detail_lbl = QLabel("📦  Packet Detail")
        detail_lbl.setStyleSheet(
            "color:#58a6ff; font-size:12px; font-weight:600; "
            "letter-spacing:0.5px;"
        )
        root.addWidget(detail_lbl)

        self._detail = QTextEdit()
        self._detail.setObjectName("logPanel")
        self._detail.setReadOnly(True)
        self._detail.setMaximumHeight(160)
        self._detail.setMinimumHeight(90)
        self._detail.setPlaceholderText(
            "Click a packet row to see layer breakdown and hex dump…"
        )
        root.addWidget(self._detail, stretch=1)

        # ── Bottom status bar ──
        bottom = QHBoxLayout()
        bottom.setSpacing(16)

        self._pkt_count_lbl = QLabel("Packets: 0")
        self._pkt_count_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        bottom.addWidget(self._pkt_count_lbl)

        self._bytes_lbl = QLabel("Bytes: 0")
        self._bytes_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        bottom.addWidget(self._bytes_lbl)

        self._status_lbl = QLabel("Ready — select an interface and click Start Capture")
        self._status_lbl.setStyleSheet("color:#484f58; font-size:11px;")
        bottom.addWidget(self._status_lbl, stretch=1)

        self._clear_btn = QPushButton("🗑  Clear")
        self._clear_btn.setFixedHeight(30)
        self._clear_btn.setToolTip("Clear all captured packets")
        self._clear_btn.clicked.connect(self._on_clear)
        bottom.addWidget(self._clear_btn)

        root.addLayout(bottom)

    # ── Interface helpers ────────────────────────────────────────────────
    def _populate_interfaces(self) -> None:
        """Fill the interface combo from Scapy's get_if_list()."""
        self._iface_combo.clear()
        self._iface_combo.addItem("(default)")
        ifaces = PacketSniffer.list_interfaces()
        for iface in ifaces:
            self._iface_combo.addItem(iface)

    # ── Capture control ──────────────────────────────────────────────────
    def _on_start(self) -> None:
        if self._sniffer and self._sniffer.isRunning():
            return

        iface_text = self._iface_combo.currentText()
        iface = "" if iface_text == "(default)" else iface_text
        bpf   = self._filter_input.text().strip()

        self._sniffer = PacketSniffer(iface=iface, bpf_filter=bpf, parent=self)
        self._sniffer.packet_captured.connect(self._on_packet)
        self._sniffer.log_message.connect(self._on_log)
        self._sniffer.error_occurred.connect(self._on_error)
        self._sniffer.stats_update.connect(self._on_stats)
        self._sniffer.start()

        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._iface_combo.setEnabled(False)
        self._filter_input.setEnabled(False)
        self._status_lbl.setText(
            f"Capturing on '{iface or 'default'}'"
            + (f"  |  filter: {bpf}" if bpf else "")
        )
        self._status_lbl.setStyleSheet("color:#3fb950; font-size:11px;")

    def _on_stop(self) -> None:
        if self._sniffer:
            self._sniffer.stop()
        self._start_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._iface_combo.setEnabled(True)
        self._filter_input.setEnabled(True)
        self._status_lbl.setText("Capture stopped.")
        self._status_lbl.setStyleSheet("color:#e3b341; font-size:11px;")

    def _on_clear(self) -> None:
        self._table.setRowCount(0)
        self._packet_store.clear()
        self._detail.clear()
        self._pkt_count_lbl.setText("Packets: 0")
        self._bytes_lbl.setText("Bytes: 0")

    # ── Sniffer signals ──────────────────────────────────────────────────
    def _on_packet(self, pkt: dict) -> None:
        """Add one captured packet as a new table row."""
        self._packet_store.append(pkt)

        row = self._table.rowCount()
        self._table.insertRow(row)

        proto = pkt.get("proto", "")
        row_bg = QColor(_PROTO_COLORS.get(proto, "#0d1117"))

        cells = [
            str(pkt.get("no", "")),
            f"{pkt.get('time', 0.0):.4f}",
            pkt.get("src", ""),
            pkt.get("dst", ""),
            proto,
            str(pkt.get("length", "")),
            pkt.get("info", ""),
        ]
        for col, text in enumerate(cells):
            item = QTableWidgetItem(text)
            item.setBackground(row_bg)
            if col == 4:  # protocol — colour the text too
                item.setForeground(QColor(self._proto_fg(proto)))
            self._table.setItem(row, col, item)

        # Auto-scroll only if user hasn't scrolled up
        vbar = self._table.verticalScrollBar()
        if vbar.value() >= vbar.maximum() - 5:
            self._table.scrollToBottom()

        # Update counters every packet
        total = len(self._packet_store)
        self._pkt_count_lbl.setText(f"Packets: {total}")

    def _on_stats(self, count: int, total_bytes: int) -> None:
        self._pkt_count_lbl.setText(f"Packets: {count}")
        self._bytes_lbl.setText(f"Bytes: {total_bytes:,}")

    def _on_log(self, msg: str) -> None:
        self._status_lbl.setText(msg)

    def _on_error(self, msg: str) -> None:
        self._status_lbl.setText(f"⚠  {msg}")
        self._status_lbl.setStyleSheet("color:#ff7b72; font-size:11px;")
        self._on_stop()
        QMessageBox.critical(
            self, "Capture Error",
            msg + "\n\nMake sure Npcap is installed and NVS is run as Administrator."
        )

    # ── Row selection → detail pane ──────────────────────────────────────
    def _on_row_selected(self) -> None:
        rows = self._table.selectedItems()
        if not rows:
            return
        row_idx = self._table.currentRow()
        if row_idx < 0 or row_idx >= len(self._packet_store):
            return
        pkt = self._packet_store[row_idx]
        self._render_detail(pkt)

    def _render_detail(self, pkt: dict) -> None:
        """Render layer breakdown + hex dump for a packet."""
        lines: list[str] = []

        lines.append(
            f'<span style="color:#58a6ff; font-weight:bold;">'
            f'Packet #{pkt["no"]} — {pkt["proto"]} — '
            f'{pkt["length"]} bytes @ {pkt["time"]:.6f}s</span>'
        )
        lines.append(
            f'<span style="color:#8b949e;">  '
            f'{pkt["src"]} → {pkt["dst"]}</span>'
        )
        lines.append(
            f'<span style="color:#3fb950;">  Info: {pkt["info"]}</span>'
        )
        lines.append(
            f'<span style="color:#e3b341;">  Layers: {pkt["layers"]}</span>'
        )

        # Hex dump (first 128 bytes)
        raw = bytes.fromhex(pkt.get("raw_hex", ""))[:128]
        if raw:
            lines.append('<span style="color:#484f58;">  ── Hex Dump (first 128 B) ──</span>')
            hex_rows = []
            for i in range(0, len(raw), 16):
                chunk = raw[i:i + 16]
                hex_part  = " ".join(f"{b:02x}" for b in chunk).ljust(48)
                ascii_part = "".join(
                    chr(b) if 32 <= b < 127 else "." for b in chunk
                )
                hex_rows.append(
                    f'<span style="color:#484f58;">{i:04x}  </span>'
                    f'<span style="color:#c9d1d9; font-family:monospace;">'
                    f'{hex_part}</span>'
                    f'<span style="color:#8b949e;">  {ascii_part}</span>'
                )
            lines.extend(hex_rows)

        self._detail.setHtml("<br>".join(lines))

    @staticmethod
    def _proto_fg(proto: str) -> str:
        """Return a bright foreground colour for the protocol cell."""
        return {
            "HTTP":  "#56d364",
            "DNS":   "#79c0ff",
            "ARP":   "#e3b341",
            "ICMP":  "#ff7b72",
            "TLS":   "#d2a8ff",
            "UDP":   "#56d364",
            "TCP":   "#8b949e",
        }.get(proto, "#8b949e")


# ===========================================================================
# Risk Dashboard Cards
# ===========================================================================
class RiskDashboard(QFrame):
    """Horizontal layout of cards showing the count of vulnerabilities by risk level."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("riskDashboard")
        self._build_ui()

    def _build_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        self._cards = {}
        # We'll create a card for Critical, High, Medium, Low
        for risk in ["Critical", "High", "Medium", "Low"]:
            card = QFrame()
            card.setObjectName("riskCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(12, 12, 12, 12)
            card_layout.setSpacing(4)
            
            # Top stripe for color
            stripe = QFrame()
            stripe.setFixedHeight(3)
            stripe.setStyleSheet(f"background-color: {RISK_COLORS.get(risk, '#9E9E9E')}; border-radius: 1px;")
            card_layout.addWidget(stripe)

            count_lbl = QLabel("0")
            count_lbl.setStyleSheet(f"color: {RISK_COLORS.get(risk, '#9E9E9E')}; font-size: 24px; font-weight: bold;")
            count_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            
            title_lbl = QLabel(risk.upper())
            title_lbl.setStyleSheet("color: #8b949e; font-size: 10px; font-weight: bold; letter-spacing: 1px;")
            title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

            card_layout.addStretch()
            card_layout.addWidget(count_lbl)
            card_layout.addWidget(title_lbl)
            card_layout.addStretch()

            self._cards[risk] = count_lbl
            layout.addWidget(card)

    def update_counts(self, counts: dict[str, int]):
        """Update the displayed counts for each risk level."""
        for risk, count in counts.items():
            if risk in self._cards:
                self._cards[risk].setText(str(count))


# ===========================================================================
# Vulnerability Detail Panel
# ===========================================================================
class VulnDetailPanel(QFrame):
    """Panel showing detailed information and remediation for a selected CVE."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("vulnDetailPanel")
        self.setVisible(False)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        # Header: CVE ID + Risk Badge
        hdr_layout = QHBoxLayout()
        self.cve_lbl = QLabel("CVE-XXXX-XXXX")
        self.cve_lbl.setStyleSheet("color: #e6edf3; font-size: 16px; font-weight: bold;")
        hdr_layout.addWidget(self.cve_lbl)

        self.risk_badge = QLabel("Critical")
        self.risk_badge.setStyleSheet("background-color: #ff3b3b; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 11px;")
        hdr_layout.addWidget(self.risk_badge)
        
        self.cvss_lbl = QLabel("CVSS: 9.8")
        self.cvss_lbl.setStyleSheet("color: #8b949e; font-size: 12px; margin-left: 10px;")
        hdr_layout.addWidget(self.cvss_lbl)
        
        hdr_layout.addStretch()
        
        # Close button
        self.close_btn = QPushButton("✕")
        self.close_btn.setFixedSize(24, 24)
        self.close_btn.setStyleSheet("background: transparent; border: none; color: #8b949e; font-size: 14px; font-weight: bold;")
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.hide)
        hdr_layout.addWidget(self.close_btn)
        
        layout.addLayout(hdr_layout)

        # Target info
        self.target_lbl = QLabel("Affected: Port X / Service")
        self.target_lbl.setStyleSheet("color: #58a6ff; font-size: 12px; font-family: monospace;")
        layout.addWidget(self.target_lbl)

        # Description
        self.desc_lbl = QTextEdit()
        self.desc_lbl.setReadOnly(True)
        self.desc_lbl.setStyleSheet("background: transparent; border: none; color: #c9d1d9; font-size: 13px; line-height: 1.4;")
        self.desc_lbl.setMaximumHeight(60)
        layout.addWidget(self.desc_lbl)

        # Remediation
        rem_lbl = QLabel("💡 Remediation:")
        rem_lbl.setStyleSheet("color: #3fb950; font-size: 12px; font-weight: bold; margin-top: 5px;")
        layout.addWidget(rem_lbl)
        
        self.rem_text = QLabel("Upgrade software")
        self.rem_text.setWordWrap(True)
        self.rem_text.setStyleSheet("color: #e6edf3; font-size: 13px;")
        layout.addWidget(self.rem_text)

    def show_cve(self, cve: dict, port_str: str, svc_str: str):
        cve_id = cve.get("cve_id", "Unknown")
        risk = cve.get("severity", "None")
        cvss = cve.get("cvss_score", "N/A")
        desc = cve.get("description", "No description available.")
        rem = cve.get("remediation", "No specific remediation advice provided.")

        self.cve_lbl.setText(cve_id)
        self.risk_badge.setText(risk.upper())
        color = RISK_COLORS.get(risk, "#9E9E9E")
        self.risk_badge.setStyleSheet(f"background-color: {color}; color: {'black' if risk in ['Medium', 'Low', 'Info'] else 'white'}; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 11px;")
        
        self.cvss_lbl.setText(f"CVSS v3: {cvss}")
        self.target_lbl.setText(f"Affected: {port_str} ({svc_str})")
        self.desc_lbl.setText(desc)
        self.rem_text.setText(rem)
        
        self.setVisible(True)


# ===========================================================================
# Network Graph Panel (Tab 3)
# ===========================================================================
import math
import random
from PyQt6.QtCore import QTimer

class NetworkGraphPanel(QWidget):
    """Interactive force-directed graph of hosts and open ports."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("networkGraphPanel")
        self._nodes = {}  
        self._edges = []  
        self._build_ui()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._step_physics)
        self._timer.start(30)

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        
        from PyQt6.QtGui import QPainter
        self.scene = QGraphicsScene()
        self.scene.setBackgroundBrush(QColor("#0b0f15"))
        
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHint(self.view.renderHints() | QPainter.RenderHint.Antialiasing)
        self.view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.view.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.FullViewportUpdate)
        self.view.setStyleSheet("border: none;")
        
        layout.addWidget(self.view)

    def clear_graph(self):
        self.scene.clear()
        self._nodes.clear()
        self._edges.clear()

    def add_host_node(self, host: str, risk: str):
        if host in self._nodes:
            color = QColor(RISK_COLORS.get(risk, "#9E9E9E"))
            self._nodes[host]["item"].setBrush(color)
            return

        x = random.randint(-50, 50)
        y = random.randint(-50, 50)

        color = QColor(RISK_COLORS.get(risk, "#9E9E9E"))
        item = self.scene.addEllipse(-20, -20, 40, 40, QColor("#30363d"), color)
        item.setZValue(10)
        item.setToolTip(f"Host: {host}\\nRisk: {risk}")
        
        text = self.scene.addText(host)
        text.setDefaultTextColor(QColor("#e6edf3"))
        text.setZValue(11)

        self._nodes[host] = {
            "item": item,
            "text": text,
            "type": "host",
            "pos": [x, y],
            "v": [0.0, 0.0],
            "mass": 10.0
        }

    def add_port_node(self, host: str, port: int, category: str):
        key = f"{host}:{port}"
        if key in self._nodes:
            return

        from config import SERVICE_COLORS
        color_hex = SERVICE_COLORS.get(category, "#8b949e")
        color = QColor(color_hex)
        
        hx, hy = self._nodes[host]["pos"]
        x = hx + random.randint(-30, 30)
        y = hy + random.randint(-30, 30)

        item = self.scene.addEllipse(-10, -10, 20, 20, QColor("#30363d"), color)
        item.setZValue(5)
        item.setToolTip(f"Port: {port}/tcp\\nCategory: {category}")

        text = self.scene.addText(str(port))
        text.setDefaultTextColor(QColor("#e6edf3"))
        text.setZValue(6)

        self._nodes[key] = {
            "item": item,
            "text": text,
            "type": "port",
            "pos": [x, y],
            "v": [0.0, 0.0],
            "mass": 1.0
        }

        line = self.scene.addLine(0, 0, 0, 0, QColor("#30363d"))
        line.setZValue(1)
        self._edges.append((host, key, line))

    def _step_physics(self):
        if not self._nodes:
            return
            
        dt = 0.5
        repulsion = 8000.0
        spring_k = 0.08
        spring_l = 90.0
        damping = 0.85
        
        nodes = list(self._nodes.values())
        
        for i in range(len(nodes)):
            n1 = nodes[i]
            for j in range(i + 1, len(nodes)):
                n2 = nodes[j]
                dx = n1["pos"][0] - n2["pos"][0]
                dy = n1["pos"][1] - n2["pos"][1]
                dist_sq = dx*dx + dy*dy
                if dist_sq < 0.1:
                    dx += random.random()
                    dist_sq = dx*dx + dy*dy
                
                dist = math.sqrt(dist_sq)
                force = repulsion / dist_sq
                
                fx = force * dx / dist
                fy = force * dy / dist
                
                n1["v"][0] += fx / n1["mass"] * dt
                n1["v"][1] += fy / n1["mass"] * dt
                n2["v"][0] -= fx / n2["mass"] * dt
                n2["v"][1] -= fy / n2["mass"] * dt

        for k1, k2, line in self._edges:
            n1 = self._nodes[k1]
            n2 = self._nodes[k2]
            dx = n2["pos"][0] - n1["pos"][0]
            dy = n2["pos"][1] - n1["pos"][1]
            dist = math.sqrt(dx*dx + dy*dy)
            if dist < 0.1:
                dist = 0.1
                
            force = spring_k * (dist - spring_l)
            fx = force * dx / dist
            fy = force * dy / dist
            
            n1["v"][0] += fx / n1["mass"] * dt
            n1["v"][1] += fy / n1["mass"] * dt
            n2["v"][0] -= fx / n2["mass"] * dt
            n2["v"][1] -= fy / n2["mass"] * dt
            
            line.setLine(n1["pos"][0], n1["pos"][1], n2["pos"][0], n2["pos"][1])

        for n in nodes:
            n["v"][0] -= n["pos"][0] * 0.005
            n["v"][1] -= n["pos"][1] * 0.005

        for n in nodes:
            n["v"][0] *= damping
            n["v"][1] *= damping
            n["pos"][0] += n["v"][0] * dt
            n["pos"][1] += n["v"][1] * dt
            
            n["item"].setPos(n["pos"][0], n["pos"][1])
            rect = n["text"].boundingRect()
            n["text"].setPos(n["pos"][0] - rect.width()/2, n["pos"][1] - rect.height()/2)


# ===========================================================================
# Main Window
# ===========================================================================
class MainWindow(QMainWindow):
    """Root application window — wires all panels and the ScanWorker."""


    def __init__(self) -> None:
        super().__init__()
        self._worker: Optional[ScanWorker] = None
        self._scan_results: dict = {}
        self._scan_start_time: Optional[float] = None
        self._timer_id: Optional[int] = None
        self._base_dir = Path(__file__).parent

        self.setWindowTitle(f"{APP_NAME}  v{APP_VERSION}")
        self.setMinimumSize(1100, 720)
        self.resize(1360, 820)

        self._build_ui()
        self._connect_signals()

    # ── UI Construction ─────────────────────────────────────────────────
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # ── Global header / title bar ──
        root_layout.addWidget(self._make_header())

        # ── Tab widget: Tab1 = Scanner, Tab2 = Sniffer ──
        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(False)
        root_layout.addWidget(self._tabs, stretch=1)

        # ── Tab 1: Active Scanner ──────────────────────────────────────
        scanner_widget = QWidget()
        scanner_layout = QVBoxLayout(scanner_widget)
        scanner_layout.setContentsMargins(0, 0, 0, 0)
        scanner_layout.setSpacing(0)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(1)

        # Left side panel
        self._input_panel = InputPanel()
        side_frame = QFrame()
        side_frame.setObjectName("sidePanel")
        side_frame.setFixedWidth(260)
        side_layout = QVBoxLayout(side_frame)
        side_layout.setContentsMargins(0, 0, 0, 0)
        side_layout.addWidget(self._input_panel)
        splitter.addWidget(side_frame)

        # Right main area (tree + log stacked vertically)
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(12, 12, 12, 0)
        right_layout.setSpacing(10)

        self._dashboard = RiskDashboard()
        right_layout.addWidget(self._dashboard)

        results_label = QLabel("🔍  Scan Results")
        results_label.setStyleSheet(
            "color:#58a6ff; font-size:13px; font-weight:600; letter-spacing:0.5px;"
        )
        right_layout.addWidget(results_label)

        self._tree = ResultsTree()
        right_layout.addWidget(self._tree, stretch=3)
        
        self._vuln_panel = VulnDetailPanel()
        right_layout.addWidget(self._vuln_panel)

        log_label = QLabel("📋  Activity Log")
        log_label.setStyleSheet(
            "color:#58a6ff; font-size:13px; font-weight:600; letter-spacing:0.5px;"
        )
        right_layout.addWidget(log_label)

        self._log = LogPanel()
        self._log.setMaximumHeight(200)
        self._log.setMinimumHeight(120)
        right_layout.addWidget(self._log, stretch=1)

        bottom_bar = self._make_bottom_bar()
        right_layout.addWidget(bottom_bar)

        splitter.addWidget(right_widget)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)

        scanner_layout.addWidget(splitter, stretch=1)
        self._tabs.addTab(scanner_widget, "🛡  Active Scanner")

        # ── Tab 2: Passive Packet Sniffer ─────────────────────────────
        self._sniffer_panel = SnifferPanel()
        self._tabs.addTab(self._sniffer_panel, "📡  Packet Sniffer")

        # ── Tab 3: Network Graph ───────────────────────────────
        self._graph_panel = NetworkGraphPanel()
        self._tabs.addTab(self._graph_panel, "🕸  Network Graph")

        # ── Status bar ──
        self._status_bar = QStatusBar()
        self.setStatusBar(self._status_bar)
        self._status_bar.showMessage("Ready — enter a target and click Start Scan")


    def _make_header(self) -> QWidget:
        header = QWidget()
        header.setFixedHeight(56)
        header.setStyleSheet(
            "background: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
            "stop:0 #161b22, stop:0.5 #1c2128, stop:1 #161b22);"
            "border-bottom: 1px solid #30363d;"
        )
        layout = QHBoxLayout(header)
        layout.setContentsMargins(20, 0, 20, 0)

        shield = QLabel("🛡")
        shield.setFont(QFont("Segoe UI Emoji", 22))
        layout.addWidget(shield)

        title = QLabel(APP_NAME)
        title.setStyleSheet(
            "color:#e6edf3; font-size:17px; font-weight:700; "
            "letter-spacing:0.5px; margin-left:8px;"
        )
        layout.addWidget(title)
        layout.addStretch()

        ver = QLabel(f"v{APP_VERSION}")
        ver.setStyleSheet("color:#484f58; font-size:12px;")
        layout.addWidget(ver)
        return header

    def _make_bottom_bar(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(52)
        bar.setStyleSheet(
            "background-color:#161b22; border-top:1px solid #30363d;"
            "margin:0; padding:0;"
        )
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(16)

        progress_lbl = QLabel("Progress:")
        progress_lbl.setStyleSheet("color:#8b949e; font-size:12px;")
        layout.addWidget(progress_lbl)

        self._progress = QProgressBar()
        self._progress.setValue(0)
        self._progress.setFixedHeight(10)
        self._progress.setToolTip("Scan progress")
        layout.addWidget(self._progress, stretch=1)

        self._pct_label = QLabel("0%")
        self._pct_label.setStyleSheet("color:#8b949e; font-size:12px; min-width:32px;")
        layout.addWidget(self._pct_label)

        self._report_btn = QPushButton("📄  Generate Report")
        self._report_btn.setObjectName("reportBtn")
        self._report_btn.setEnabled(False)
        self._report_btn.setFixedHeight(34)
        self._report_btn.setToolTip("Export scan results to JSON or PDF")
        layout.addWidget(self._report_btn)
        return bar

    # ── Signal / Slot Wiring ─────────────────────────────────────────────
    def _connect_signals(self) -> None:
        self._input_panel.scan_btn.clicked.connect(self._on_scan_clicked)
        self._input_panel.stop_btn.clicked.connect(self._on_stop_clicked)
        self._report_btn.clicked.connect(self._on_report_clicked)
        self._tree.itemClicked.connect(self._on_tree_item_clicked)

    @pyqtSlot(QTreeWidgetItem, int)
    def _on_tree_item_clicked(self, item: QTreeWidgetItem, column: int):
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data or data.get("type") != "port":
            self._vuln_panel.hide()
            return
        
        cves = data.get("cves", [])
        if not cves:
            self._vuln_panel.hide()
            return
            
        # Show details for the most severe CVE, or the first one if all same
        cve = sorted(cves, key=lambda c: SEVERITY_ORDER.index(c.get("severity", "Info")))[0]
        svc = item.text(CCOL_SERVICE)
        ver = item.text(CCOL_VERSION)
        svc_str = f"{svc} {ver}".strip()
        port_str = f"{data['port']}/tcp"
        self._vuln_panel.show_cve(cve, port_str, svc_str)

    # ── Scan Control ─────────────────────────────────────────────────────
    @pyqtSlot()
    def _on_scan_clicked(self) -> None:
        target = self._input_panel.target
        if not target:
            QMessageBox.warning(self, "Input Required", "Please enter a target IP or CIDR range.")
            return

        # Reset UI
        self._tree.clear_results()
        self._log.clear()
        self._graph_panel.clear_graph()
        self._progress.setValue(0)
        self._pct_label.setText("0%")
        self._report_btn.setEnabled(False)
        self._scan_results = {}
        self._input_panel.info_hosts_label.setText("Hosts found: —")
        self._input_panel.info_ports_label.setText("Open ports: —")
        self._input_panel.info_cves_label.setText("CVEs matched: —")
        self._input_panel.info_time_label.setText("Elapsed: —")

        self._log.append_log(
            f"Starting {self._input_panel.intensity.upper()} scan on {target} …",
            "INFO",
        )

        self._input_panel.set_scanning(True)
        self._status_bar.showMessage(f"Scanning {target} …")

        # Start elapsed timer
        self._scan_start_time = __import__("time").time()
        self._timer_id = self.startTimer(1000)

        # Create and connect the worker
        self._worker = ScanWorker(target, self._input_panel.intensity, self)

        self._worker.host_discovered.connect(self._on_host_discovered)
        self._worker.port_open.connect(self._on_port_open)
        self._worker.vuln_found.connect(self._on_vuln_found)
        self._worker.os_detected.connect(self._on_os_detected)
        self._worker.progress_update.connect(self._on_progress)
        self._worker.log_message.connect(self._log.append_log)
        self._worker.scan_complete.connect(self._on_scan_complete)
        self._worker.error_occurred.connect(self._on_error)

        self._worker.start()

    @pyqtSlot()
    def _on_stop_clicked(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.stop()
            self._log.append_log("Scan stopped by user.", "WARN")
            self._status_bar.showMessage("Scan stopped.")
        self._input_panel.set_scanning(False)
        if self._timer_id is not None:
            self.killTimer(self._timer_id)
            self._timer_id = None

    def timerEvent(self, event) -> None:
        """Update elapsed time label every second."""
        if self._scan_start_time:
            import time
            elapsed = int(time.time() - self._scan_start_time)
            mins, secs = divmod(elapsed, 60)
            self._input_panel.info_time_label.setText(
                f"Elapsed: {mins:02d}:{secs:02d}"
            )

    # ── Worker Slots ─────────────────────────────────────────────────────
    @pyqtSlot(dict)
    def _on_host_discovered(self, data: dict) -> None:
        ip = data.get("ip", "")
        status = data.get("status", "up")
        self._tree.add_host(ip, status)
        self._scan_results.setdefault(ip, {"status": status, "ports": {}})
        count = len(self._scan_results)
        self._input_panel.info_hosts_label.setText(f"Hosts found: {count}")
        self._status_bar.showMessage(f"Scanning … {count} host(s) found so far")
        self._graph_panel.add_host_node(ip, "Low")

    @pyqtSlot(str, int, str, str)
    def _on_port_open(self, host: str, port: int, service: str, version: str) -> None:
        self._tree.add_port(host, port, service, version)
        host_data = self._scan_results.setdefault(host, {"ports": {}})
        host_data["ports"][port] = {"service": service, "version": version, "cves": []}
        total_ports = sum(
            len(v.get("ports", {})) for v in self._scan_results.values()
        )
        self._input_panel.info_ports_label.setText(f"Open ports: {total_ports}")
        from config import PORT_CATEGORIES
        cat = PORT_CATEGORIES.get(port, "Unknown")
        self._graph_panel.add_port_node(host, port, cat)

    @pyqtSlot(str, str)
    def _on_os_detected(self, host: str, os_guess: str) -> None:
        self._tree.update_host_os(host, os_guess)
        if host in self._scan_results:
            self._scan_results[host]["os_guess"] = os_guess

    @pyqtSlot(str, int, list)
    def _on_vuln_found(self, host: str, port: int, cves: list) -> None:
        self._tree.update_port_vulns(host, port, cves)
        if host in self._scan_results:
            port_data = self._scan_results[host]["ports"].get(port, {})
            port_data["cves"] = cves
            port_data["risk"] = compute_risk_level(cves)
            from config import SEVERITY_ORDER
            highest_risk = "Low"
            for pdata in self._scan_results[host]["ports"].values():
                r = pdata.get("risk", "Low")
                if r in SEVERITY_ORDER and SEVERITY_ORDER.index(r) < SEVERITY_ORDER.index(highest_risk):
                    highest_risk = r
            self._graph_panel.add_host_node(host, highest_risk)

        total_cves = sum(
            sum(len(p.get("cves", [])) for p in v.get("ports", {}).values())
            for v in self._scan_results.values()
        )
        self._input_panel.info_cves_label.setText(f"CVEs matched: {total_cves}")
        self._update_dashboard()

    def _update_dashboard(self) -> None:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for v in self._scan_results.values():
            for pdata in v.get("ports", {}).values():
                for cve in pdata.get("cves", []):
                    sev = cve.get("severity", "None")
                    if sev in counts:
                        counts[sev] += 1
        self._dashboard.update_counts(counts)

    @pyqtSlot(int)
    def _on_progress(self, value: int) -> None:
        self._progress.setValue(value)
        self._pct_label.setText(f"{value}%")

    @pyqtSlot(dict)
    def _on_scan_complete(self, results: dict) -> None:
        self._scan_results = results
        self._input_panel.set_scanning(False)
        self._report_btn.setEnabled(bool(results))
        self._progress.setValue(100)
        self._pct_label.setText("100%")
        self._status_bar.showMessage("Scan complete — results ready")
        self._log.append_log("✅ Scan finished!", "SUCCESS")
        if self._timer_id is not None:
            self.killTimer(self._timer_id)
            self._timer_id = None

    @pyqtSlot(str)
    def _on_error(self, message: str) -> None:
        self._log.append_log(f"ERROR: {message}", "ERROR")
        QMessageBox.critical(self, "Scan Error", message)

    # ── Report Generation ────────────────────────────────────────────────
    @pyqtSlot()
    def _on_report_clicked(self) -> None:
        if not self._scan_results:
            QMessageBox.information(self, "No Data", "No scan results to export.")
            return

        menu = QMenu(self)
        json_action = menu.addAction("📄  Export JSON")
        pdf_action  = menu.addAction("📑  Export PDF")
        menu.addSeparator()
        open_action = menu.addAction("📂  Open Reports Folder")

        action = menu.exec(self._report_btn.mapToGlobal(
            self._report_btn.rect().bottomLeft()
        ))

        rgen = ReportGenerator(self._scan_results, self._input_panel.target)

        try:
            if action == json_action:
                path = rgen.export_json(self._base_dir)
                self._log.append_log(f"JSON report saved: {path}", "SUCCESS")
                QMessageBox.information(
                    self, "Report Saved",
                    f"JSON report exported to:\n{path}"
                )
            elif action == pdf_action:
                path = rgen.export_pdf(self._base_dir)
                self._log.append_log(f"PDF report saved: {path}", "SUCCESS")
                QMessageBox.information(
                    self, "Report Saved",
                    f"PDF report exported to:\n{path}"
                )
            elif action == open_action:
                rdir = self._base_dir / REPORT_DIR_NAME
                rdir.mkdir(exist_ok=True)
                os.startfile(str(rdir))
        except ImportError as e:
            QMessageBox.critical(
                self, "Missing Library",
                f"Could not generate report: {e}\n\nRun: pip install fpdf2"
            )
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to export report:\n{e}")


# ===========================================================================
# Entry Point
# ===========================================================================
def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setStyleSheet(DARK_STYLESHEET + SNIFFER_EXTRA_STYLE)

    # High-DPI: always enabled in PyQt6, no attribute needed

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
