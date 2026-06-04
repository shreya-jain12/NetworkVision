# NetworkVision

## AI-Powered Network Traffic Monitoring and Attack Detection System

<p align="center">
  <strong>🛡️ Real-time network monitoring • 🤖 AI anomaly detection • 📊 Interactive dashboard</strong>
</p>

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [API Reference](#api-reference)
- [Testing](#testing)
- [Architecture](#architecture)
- [Screenshots](#screenshots)
- [License](#license)

---

## 🔍 Overview

**NetworkVision** is a comprehensive network traffic monitoring and attack detection tool designed for cybersecurity professionals and students. It captures live network packets, analyzes traffic patterns, detects various attack types, and uses AI-based anomaly detection to identify threats.

The system directly satisfies the problem statement:

> *"Network Traffic Monitoring and Attack Detection – Develop a tool for monitoring network packets and detecting attacks such as port scanning, brute force attempts, and suspicious traffic patterns."*

---

## ✨ Features

### Network Monitoring
- **Live Packet Capture** — Real-time TCP, UDP, and ICMP packet capture using Scapy
- **Traffic Analysis** — Packets per second, active connections, protocol distribution
- **Simulation Mode** — Synthetic traffic generation when Npcap is unavailable

### Attack Detection
- **Port Scan Detection** — SYN scans, fast scans, sequential port scans
- **Brute Force Detection** — Repeated login attempts on SSH, RDP, FTP, and 12+ services
- **Suspicious Activity** — Traffic spikes, unusual packet rates, abnormal connection patterns
- **AI Anomaly Detection** — Isolation Forest model for automated threat classification

### Dashboard & Reporting
- **Web Dashboard** — 5-page responsive cybersecurity-themed interface
- **Real-time Charts** — Traffic trends, protocol distribution, attack history (Chart.js)
- **Alert Management** — Severity-based alerts with deduplication and resolution
- **Report Generation** — PDF and CSV security reports with recommendations
- **Email Notifications** — Optional email alerts for HIGH/CRITICAL threats

### AI Engine
- **Isolation Forest** — Unsupervised ML for anomaly detection
- **5 Traffic Features** — Packet rate, connection rate, unique IPs, unique ports, avg packet size
- **Auto-Training** — Model trains automatically on baseline traffic
- **Threat Scoring** — 0-100 scale with Normal/Suspicious/Malicious classification

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend | Python 3.10+, Flask |
| Network | Scapy (AsyncSniffer) |
| Database | SQLite3 |
| AI/ML | scikit-learn (Isolation Forest) |
| Frontend | HTML5, CSS3, JavaScript ES6 |
| UI Framework | Bootstrap 5.3 |
| Charts | Chart.js 4.x |
| PDF Export | ReportLab |
| Icons | Font Awesome 6 |
| Fonts | Inter, JetBrains Mono |

---

## 📁 Project Structure

```
NetworkVision/
├── app.py                          # Flask application entry point
├── config.py                       # Configuration constants
├── requirements.txt                # Python dependencies
├── setup.bat                       # Windows setup script
├── test_system.py                  # Testing & simulation script
├── README.md                       # This file
│
├── backend/                        # Backend modules
│   ├── __init__.py
│   ├── packet_sniffer.py           # Packet capture engine
│   ├── traffic_analyzer.py         # Traffic statistics
│   ├── port_scan_detector.py       # Port scan detection
│   ├── bruteforce_detector.py      # Brute force detection
│   ├── suspicious_activity_detector.py  # Suspicious traffic detection
│   ├── ai_detector.py             # AI anomaly detection (Isolation Forest)
│   ├── alert_manager.py           # Alert management system
│   ├── database.py                # SQLite database layer
│   ├── report_generator.py        # PDF/CSV report generation
│   ├── email_alerts.py            # Email notification system
│   └── logger.py                  # Logging system
│
├── templates/                      # Jinja2 HTML templates
│   ├── base.html                   # Base layout (sidebar + topbar)
│   ├── dashboard.html              # Main dashboard
│   ├── traffic.html                # Live traffic viewer
│   ├── alerts.html                 # Alert management
│   ├── analytics.html              # Charts & analytics
│   └── reports.html                # Report generation
│
├── static/                         # Static frontend assets
│   ├── css/style.css               # Cybersecurity dark theme
│   └── js/
│       ├── dashboard.js            # Dashboard real-time logic
│       ├── traffic.js              # Live traffic display
│       ├── alerts.js               # Alert management logic
│       ├── analytics.js            # Chart.js visualizations
│       └── reports.js              # Report page logic
│
├── database/                       # SQLite database (auto-created)
│   └── networkvision.db
│
├── logs/                           # Log files
│   ├── system.log
│   └── alerts.log
│
├── reports/                        # Generated reports (PDF/CSV)
├── models/                         # Trained AI model files
│
└── docs/                           # Documentation
    ├── SRS.md                      # Software Requirements Specification
    ├── architecture_diagram.md
    ├── data_flow_diagram.md
    ├── use_case_diagram.md
    └── internship_report.md
```

---

## 🚀 Installation

### Prerequisites
- Python 3.10 or higher
- pip (Python package manager)
- **Optional:** [Npcap](https://npcap.com/) for live packet capture on Windows

### Quick Setup (Windows)

```batch
# Clone or download the project
cd NetworkVision

# Run the setup script
setup.bat
```

### Manual Setup

```bash
# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (Linux/Mac)
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Initialize database
python -c "from backend.database import init_db; init_db()"
```

---

## 💻 Usage

### Starting the Application

```bash
# Activate virtual environment
venv\Scripts\activate

# Start NetworkVision
python app.py
```

The dashboard will be available at: **http://localhost:5000**

### Navigation

| Page | URL | Description |
|------|-----|-------------|
| Dashboard | `/` | Overview with stats, charts, AI status |
| Live Traffic | `/traffic` | Real-time packet viewer |
| Alerts | `/alerts` | Security alerts with filters |
| Analytics | `/analytics` | Charts and traffic analysis |
| Reports | `/reports` | Generate and download reports |

### Capture Modes

- **Live Mode** — Captures real network traffic (requires Npcap)
- **Simulation Mode** — Generates synthetic traffic for demonstration (auto-detected)

---

## 📡 API Reference

### Dashboard
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/dashboard` | GET | Aggregated dashboard statistics |

### Traffic
| Endpoint | Method | Params | Description |
|----------|--------|--------|-------------|
| `/api/traffic` | GET | `limit`, `offset`, `protocol`, `src_ip` | Recent traffic logs |
| `/api/traffic/stats` | GET | — | Real-time traffic statistics |

### Alerts
| Endpoint | Method | Params | Description |
|----------|--------|--------|-------------|
| `/api/alerts` | GET | `limit`, `type`, `severity` | Alert list |
| `/api/alerts/<id>/resolve` | POST | — | Resolve alert |

### Anomalies
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/anomalies` | GET | AI detection results |

### Reports
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/reports/generate` | POST | Generate report |
| `/api/reports` | GET | List reports |
| `/api/reports/<filename>` | GET | Download report |

### Capture Control
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/capture/start` | POST | Start capture |
| `/api/capture/stop` | POST | Stop capture |
| `/api/capture/status` | GET | Capture status |

---

## 🧪 Testing

### Using the Test Script

```bash
# Run all tests
python test_system.py

# Run specific test
python test_system.py port_scan
python test_system.py brute_force
python test_system.py spike
python test_system.py ai
```

### Manual Testing

#### Port Scan Detection (using Nmap)
```bash
nmap -sS -p 1-100 <target_ip>
```

#### Brute Force Detection
```bash
# Simulate SSH brute force (using hydra or custom script)
# The system detects >10 connections to port 22 within 60 seconds
```

#### Traffic Spike Detection
```bash
# Use a packet generator like hping3
hping3 -S --flood <target_ip>
```

---

## 🏗️ Architecture

The system follows a modular pipeline architecture:

```
Network Interface
       ↓
┌─────────────────┐
│  Packet Sniffer │ (Scapy AsyncSniffer / Simulation)
└────────┬────────┘
         ↓
   ┌─────────────┐
   │   Queue      │ (Thread-safe packet queue)
   └──────┬──────┘
          ↓
   ┌──────────────────────────────────────┐
   │          Packet Processor            │
   │  (Batch DB insert + callback fan-out)│
   └──┬────────┬────────┬────────┬───────┘
      ↓        ↓        ↓        ↓
   Traffic   Port     Brute   Suspicious
   Analyzer  Scan     Force    Activity
             Detect   Detect   Detect
      ↓        ↓        ↓        ↓
   ┌──────────────────────────────────────┐
   │          Alert Manager               │
   │  (Dedup + DB store + Email notify)   │
   └──────────────┬──────────────────────┘
                  ↓
   ┌──────────────────────────────────────┐
   │          AI Detector                 │
   │  (Isolation Forest → Threat Score)   │
   └──────────────┬──────────────────────┘
                  ↓
   ┌──────────────────────────────────────┐
   │       Flask API + Dashboard          │
   │  (HTML/CSS/JS + REST endpoints)      │
   └──────────────────────────────────────┘
```

---

## 🔒 Security

- **Parameterized SQL queries** — Prevents SQL injection
- **Input validation** — All API parameters validated
- **Filename sanitization** — Report downloads use safe filenames
- **Secret key** — Flask sessions secured with configurable secret key
- **WAL mode** — SQLite uses Write-Ahead Logging for safe concurrent access

---

## 📄 License

This project is developed for educational purposes as part of a B.Tech Cyber Security Internship.

---

<p align="center">
  <strong>NetworkVision</strong> — Protecting networks with intelligence<br>
  Built with ❤️ for cybersecurity
</p>
