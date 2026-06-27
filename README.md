# 🛡 Cyber Sentinel

A modular, production-quality cybersecurity dashboard built with Python and Flask.
Designed as a portfolio project that demonstrates core SOC analyst and junior
penetration-tester workflows in a clean, professional web interface.

---

## Features

| Module | Description |
|---|---|
| **Port Scanner** | TCP connect scan against any IPv4/IPv6 target, 1–1024 port range limit, service detection |
| **Packet Sniffer** | Live IP packet capture via Scapy with interface auto-detection and privilege guidance |
| **Log Analyzer** | Upload and analyse log files for failed logins, errors, suspicious patterns |
| **File Integrity Monitor** | SHA-256 baseline hashing, change/delete detection across any folder |
| **Threat Detection Engine** | SOC-style rules: Port Scan, Brute Force, Excessive ICMP, File Tampering |
| **Alert Manager** | Create, filter, resolve, and paginate security alerts |
| **PDF Reports** | 8-section professional PDF: summary, port scans, packets, logs, integrity, threats, alerts, history |
| **Scan History** | Searchable, filterable, paginated audit trail across all modules |
| **Dashboard** | At-a-glance stats, threat level, open alerts, recent activity |

### Security
- CSRF protection on every HTML form (Flask-WTF)
- Server-side input validation in every module
- Path traversal prevention on report downloads
- Graceful error handling — no unhandled exceptions reach the user
- Threat and alert deduplication (24-hour fingerprinting)

---

## Installation

### Requirements
- Python 3.10+
- On **Windows**: [Npcap](https://npcap.com/) for packet capture
- On **Linux/macOS**: `libpcap` (`sudo apt install libpcap-dev`)

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/yourname/cyber-sentinel.git
cd cyber-sentinel

# 2. Create and activate a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

The app starts at **http://127.0.0.1:5000**.

> **Packet capture** requires elevated privileges:
> - Windows: run your terminal as Administrator
> - Linux/macOS: `sudo python app.py`

---

## Project Architecture

```
cyber-sentinel/
├── app.py                  # Flask routes, CSRF, request/response wiring
├── config.py               # Paths, secret key, upload limits
├── requirements.txt
├── README.md
│
├── database/
│   └── database.py         # All SQLite access, schema init, pagination helpers
│
├── modules/
│   ├── alert_manager.py    # Alert validation
│   ├── integrity_monitor.py# SHA-256 folder scanning
│   ├── log_analyzer.py     # Log pattern matching
│   ├── packet_sniffer.py   # Scapy capture, interface listing
│   ├── port_scanner.py     # TCP connect scan
│   ├── report_generator.py # ReportLab PDF builder
│   └── threat_engine.py    # Detection rules, deduplication
│
├── templates/
│   ├── base.html           # Layout, sidebar, flash messages
│   ├── dashboard.html
│   ├── scanner.html
│   ├── sniffer.html
│   ├── logs.html
│   ├── integrity.html
│   ├── threats.html
│   ├── alerts.html
│   ├── reports.html
│   └── history.html
│
├── static/
│   ├── css/style.css       # Dark theme design system
│   └── js/script.js        # Loading states, flash auto-dismiss
│
├── database/
│   └── database.db         # SQLite (auto-created)
├── uploads/                # Uploaded log files
└── reports/                # Generated PDFs
```

---

## 📸 Screenshots
### Dashboard
![Dashboard](screenshots/Dashboard.png)
---
### Packet Sniffer
![Packet Sniffer](screenshots/PacketSniffer.png)
---
### Captured Packets
![Captured Packets](screenshots/CapturePacket.png)
---
### File Integrity Monitor
![File Integrity Monitor](screenshots/Filename_Modifies.png)
---
### Threat Detection
![Threat Detection](screenshots/Threat_detection_on_fileName_Change.png)
---
### Alert Center
![Alert Center](screenshots/AlertCenter.png)
---
### Report Generation
![Report Generation](screenshots/Report_Generation.png)
---
### Generated PDF (Page 1)
![PDF Page 1](screenshots/pdfPage1.png)
---
### Generated PDF (Page 2)
![PDF Page 2](screenshots/PDFPage2.png)
---
### Scan History
![Scan History](screenshots/History.png)


## Usage Guide

### Port Scanner
1. Navigate to **Port Scanner**
2. Enter a valid IP address (e.g. `127.0.0.1`)
3. Set start and end ports (max range: 1024)
4. Click **Run Scan** — results save automatically

### Packet Sniffer
1. Navigate to **Packet Sniffer**
2. Select a network interface from the dropdown (auto-detected)
3. Set packet count and timeout
4. Click **Start Capture** (requires elevated privileges)

### Log Analyzer
1. Navigate to **Log Analyzer**
2. Upload a `.log` or `.txt` file
3. The analyzer detects failed logins, errors, and suspicious patterns

### File Integrity Monitor
1. Navigate to **Integrity Monitor**
2. Enter a folder path (e.g. `C:\Users\Public` or `/etc`)
3. First run creates a baseline; subsequent runs detect changes

### Threat Detection
1. Collect telemetry using the modules above
2. Navigate to **Threat Detection**
3. Click **Evaluate Rules** — threats and alerts are created automatically

### PDF Reports
1. Navigate to **Reports**
2. Click **Generate PDF**
3. Download the report — covers all 8 sections

---

## Future Improvements

- [ ] User authentication (login/logout)
- [ ] Real-time websocket dashboard updates
- [ ] REST API endpoints
- [ ] Docker container support
- [ ] Email/webhook alert notifications
- [ ] Custom detection rule editor
- [ ] Scheduled scans
- [ ] Multi-user role support (analyst, admin)
- [ ] Export alerts/threats to CSV
- [ ] Integration with VirusTotal or Shodan APIs

---

## License

MIT License — free for personal and educational use.

---

## Disclaimer

This tool is intended for **educational use and authorised testing only**.
Always obtain written permission before scanning or capturing traffic on
networks you do not own.
