<div align="center">

# 🌐 Network Packet Sniffer

**A powerful, real-time network traffic analysis tool with AI-powered insights, intrusion detection, and live visualization — built entirely in Java.**

[![Java](https://img.shields.io/badge/Java-11%2B-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=for-the-badge)]()
[![UI](https://img.shields.io/badge/UI-Java%20Swing%20%2B%20FlatLaf-blueviolet?style=for-the-badge)]()

<br/>

![Packet Sniffer Banner](https://via.placeholder.com/900x200/1a1a2e/00d4ff?text=Network+Packet+Sniffer+%E2%80%94+Real-Time+Traffic+Analysis+%26+Security+Monitoring)

</div>

---

## 📖 Overview

**Network Packet Sniffer** is a feature-rich desktop application for capturing, analyzing, and monitoring network traffic in real time. Designed for network engineers, security researchers, and students, it combines a clean Java Swing interface with advanced capabilities typically found in enterprise tools.

From live packet capture and BPF filtering to AI-powered packet explanation via Google Gemini, and automatic intrusion detection for port scans, ARP spoofing, and DoS attacks — this tool offers a full suite of network analysis features in a single, self-contained application.

> ⚠️ **Ethical Use Notice:** This tool is intended for authorized network monitoring, security research, and educational purposes only. Always ensure you have proper authorization before capturing network traffic.

---

## ✨ Features at a Glance

| # | Feature | Description |
|---|---------|-------------|
| 1 | 🤖 **AI Packet Explanation** | Send any packet to Google Gemini for plain-English security analysis |
| 2 | 📊 **Live Traffic Charts** | Real-time packets/sec line chart + protocol distribution pie chart |
| 3 | 🔍 **BPF Packet Filtering** | Apply Berkeley Packet Filter expressions during live capture |
| 4 | 🛡️ **Intrusion Detection** | Automatic alerts for port scans, ARP spoofing, and DoS attacks |
| 5 | 💾 **SQLite Persistence** | All packets saved to a local database with full-text search |
| 6 | 📤 **Multi-Format Export** | Export captures as `.pcap`, `.csv`, or `.json` |
| 7 | 📂 **PCAP File Import** | Open and replay saved `.pcap` files at 1x, 5x, or instant speed |

---

## 🖥️ Screenshots

<div align="center">

| Main Interface | Packet Viewer | Intrusion Alerts |
|:-:|:-:|:-:|
| *Interface selection and session management* | *Live packet list with real-time charts* | *Threat detection panel with severity alerts* |

</div>

---

## 🚀 Getting Started

### Prerequisites

Before running the application, ensure you have the following installed:

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Java JDK** | 11 or higher | [Download OpenJDK](https://openjdk.org/) |
| **Npcap** | Latest | Windows only — [Download here](https://npcap.com/) |
| **libpcap** | System package | Linux/macOS — install via package manager |
| **IntelliJ IDEA** | Any | Recommended IDE (Community or Ultimate) |

**Install libpcap on Linux/macOS:**
```bash
# Ubuntu / Debian
sudo apt-get install libpcap-dev

# macOS (Homebrew)
brew install libpcap
```

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/your-username/packet-sniffer.git
cd packet-sniffer

# 2. Open in IntelliJ IDEA
#    File > Open > select the 'packet-sniffer' folder

# 3. All dependencies are pre-bundled in the lib/ directory
#    No additional downloads required!
```

---

## ▶️ Running the Application

### Option A — IntelliJ IDEA (Recommended)

1. Open the project in IntelliJ IDEA
2. Navigate to `src/Main.java`
3. Right-click → **Run 'Main'** ▶️

> **Linux/macOS Note:** Packet capture requires elevated privileges. Run IntelliJ as root, or grant capture permissions:
> ```bash
> sudo setcap cap_net_raw,cap_net_admin=eip $(which java)
> ```

### Option B — Command Line

```bash
# Compile all source files
javac -d out/production -cp "lib/*" src/*.java

# Run on Windows
java -cp "out/production;lib/*" com.first.src.Main

# Run on Linux / macOS
java -cp "out/production:lib/*" com.first.src.Main
```

> **Windows Note:** Run the terminal as **Administrator** to allow packet capture.

---

## ⚙️ Configuration

All settings are managed through `config.properties` in the project root. Edit this file to customize behavior:

```properties
# ─── AI Integration ──────────────────────────────────
# Get your free API key from: https://aistudio.google.com/app/apikey
gemini.api.key=YOUR_GEMINI_API_KEY_HERE

# ─── Database ────────────────────────────────────────
# Path to the SQLite database file
db.path=packet_sniffer.db

# ─── Capture Settings ────────────────────────────────
capture.snaplen=65536       # Max bytes per packet (65536 = full packet)
capture.timeout=150         # Read timeout in milliseconds

# ─── Live Chart Settings ─────────────────────────────
chart.history.seconds=30    # How many seconds of history to display
chart.update.interval.ms=1000  # Chart refresh rate (1 second)

# ─── Intrusion Detection Thresholds ──────────────────
threat.portscan.threshold=10       # Unique ports hit before alert
threat.portscan.window.seconds=5   # Time window for port scan detection
threat.dos.threshold=200           # Packets per window before DoS alert
threat.dos.window.seconds=3        # Time window for DoS detection
```

---

## 🎯 How to Use

### 1. Live Packet Capture
1. Launch the application — the **Main Window** appears
2. Click **"Check Available Interfaces"** to list your network adapters
3. Select your target interface from the list
4. Click **"View Packets"** to open the Packet Viewer
5. Click **"Start Capturing!"** to begin live capture
6. Optionally, apply a **BPF filter** (e.g., `tcp`, `udp port 80`, `host 192.168.1.1`) and click **Apply Filter**

### 2. Detailed Packet Inspection
From the Packet Viewer, select any captured packet and click **"Detailed View"** to access:
- **Packet Header** — Layer-by-layer protocol header breakdown
- **Raw Data** — Hexadecimal + ASCII representation
- **Payload** — Decoded packet payload content
- **Packet Length** — Size details in bytes
- **Statistics** — Capture-level received/dropped packet counts
- **Explain with AI** — Sends the packet to Google Gemini for natural-language analysis

### 3. Intrusion Detection Alerts
The **⚠ Intrusion Detection Alerts** panel (bottom of Packet Viewer) updates automatically in real time. It detects:

| Threat Type | Detection Method | Trigger |
|-------------|-----------------|---------|
| **Port Scan** | SYN packet frequency analysis | >10 unique ports in 5 seconds |
| **ARP Spoofing** | ARP table inconsistency check | Single IP → multiple MACs |
| **DoS Attack** | High-volume traffic detection | >200 packets in 3 seconds |

All thresholds are configurable in `config.properties`.

### 4. PCAP File Import
1. From the Main Window, click **"Open PCAP File"**
2. Select a `.pcap`, `.pcapng`, or `.cap` file
3. Choose replay speed: **1x (Real-time)**, **5x (Fast)**, or **Instant**
4. Packets replay into the viewer exactly as captured

### 5. Session Management
- Every live capture is automatically saved as a **named session** in the SQLite database
- Click **"Load Previous Session"** from the Main Window to browse and reload any past capture
- Use **"Search DB"** in the Packet Viewer to query across all sessions by IP, protocol, or date range

### 6. Exporting Captures
From the Packet Details screen, use the **Export** dropdown to save all captured packets as:
- **PCAP** — Standard binary format, compatible with Wireshark and tcpdump
- **CSV** — Spreadsheet-friendly format with timestamp, IPs, protocol, length, summary
- **JSON** — Machine-readable structured format for custom processing

---

## 🏗️ Project Architecture

```
packet-sniffer/
├── src/                          # Java source files
│   ├── Main.java                 # Application entry point & interface selector
│   ├── ViewPackets.java          # Live capture UI, charts, BPF filters, alerts
│   ├── PacketDetails.java        # Detailed packet analysis hub
│   ├── Header.java               # Packet header viewer
│   ├── Payload.java              # Packet payload viewer
│   ├── RawData.java              # Hex/ASCII raw data viewer
│   ├── Length.java               # Packet length inspector
│   ├── CheckStats.java           # Capture statistics (received/dropped)
│   ├── ThreatDetector.java       # Intrusion detection engine (port scan, ARP, DoS)
│   ├── DatabaseManager.java      # SQLite persistence layer (save/search/sessions)
│   ├── GeminiExplainer.java      # Google Gemini AI integration
│   ├── ExportManager.java        # Multi-format export (CSV, JSON, PCAP)
│   ├── PacketUtils.java          # Shared packet parsing utilities
│   └── ConfigManager.java        # Centralized config.properties loader
│
├── lib/                          # Bundled JAR dependencies
│   ├── check-1.0-SNAPSHOT-shaded.jar   # pcap4j (packet capture)
│   ├── flatlaf-3.5.2.jar               # FlatLaf (modern Swing UI)
│   ├── jfreechart-1.5.4.jar            # JFreeChart (live charts)
│   ├── sqlite-jdbc-3.45.1.0.jar        # SQLite JDBC driver
│   ├── json-20240303.jar               # JSON library
│   └── net.sourceforge.jpcap-*.jar     # jpcap support
│
├── config.properties             # Runtime configuration file
├── packet_sniffer.db             # SQLite database (auto-created on first run)
├── DEPENDENCIES.txt              # Detailed dependency documentation
├── CONTRIBUTING.md               # Contributor guidelines
├── SECURITY.md                   # Security policy and vulnerability reporting
└── LICENSE                       # Apache License 2.0
```

### Component Interaction

```
Main.java
  ├──► ViewPackets.java
  │       ├──► ThreatDetector.java    (analyzes every packet for threats)
  │       ├──► DatabaseManager.java   (persists packets to SQLite)
  │       ├──► PacketUtils.java       (protocol detection for charts)
  │       └──► PacketDetails.java
  │               ├──► Header / Payload / RawData / Length / CheckStats
  │               ├──► GeminiExplainer.java   (AI analysis via REST API)
  │               └──► ExportManager.java     (CSV / JSON / PCAP export)
  └──► ConfigManager.java             (loaded by all components)
```

---

## 📦 Dependencies

All dependencies are pre-bundled in the `lib/` directory — no Maven or Gradle required.

| Library | Version | License | Purpose |
|---------|---------|---------|---------|
| [pcap4j](https://github.com/kaitoy/pcap4j) | 1.0 (shaded) | MIT | Core packet capture (wraps libpcap/Npcap) |
| [FlatLaf](https://github.com/JFormDesigner/FlatLaf) | 3.5.2 | Apache 2.0 | Modern flat Swing Look & Feel |
| [JFreeChart](https://github.com/jfree/jfreechart) | 1.5.4 | LGPL | Live line & pie charts |
| [SQLite JDBC](https://github.com/xerial/sqlite-jdbc) | 3.45.1.0 | Apache 2.0 | Embedded SQLite database |
| [JSON-java](https://github.com/stleary/JSON-java) | 20240303 | JSON (MIT-like) | JSON export formatting |
| [jpcap](http://jpcap.sourceforge.net/) | 0.01.16 | LGPL | Additional packet capture support |

---

## 🛡️ Security & Privacy

- **Local only:** All packet data is stored exclusively on your local machine
- **No telemetry:** The application does not transmit captured data to any external server
- **AI feature:** The Gemini AI integration sends only the selected packet's header and payload data to Google's API. This feature is entirely opt-in and requires a user-supplied API key
- **Database:** The SQLite database (`packet_sniffer.db`) is created locally in the project directory

For vulnerability reporting and the full security policy, see [SECURITY.md](SECURITY.md).

---

## 🐛 Troubleshooting

**"No interfaces found" or empty interface list**
- Windows: Ensure [Npcap](https://npcap.com/) is installed and run the application as Administrator
- Linux: Run with `sudo` or grant raw socket permissions via `setcap`
- macOS: Run with `sudo` or check System Preferences → Security for libpcap access

**Application launches but capture doesn't start**
- Confirm the correct network interface is selected (try all listed interfaces)
- Check that no other application is exclusively locking the network interface
- On Linux, verify libpcap is installed: `sudo apt install libpcap-dev`

**Gemini AI feature shows "API key not configured"**
- Edit `config.properties` and set `gemini.api.key=YOUR_KEY`
- Get a free key at [https://aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey)

**Database errors on startup**
- The `packet_sniffer.db` file is auto-created in the directory from which you run the app
- Ensure you have write permissions to the project directory

**PCAP export fails**
- PCAP export requires an active live capture session (a valid `PcapHandle`)
- Use CSV or JSON export when working with previously loaded sessions or PCAP file imports

---

## 🤝 Contributing

Contributions are warmly welcomed! Whether it's a bug fix, new feature, or documentation improvement, please see [CONTRIBUTING.md](CONTRIBUTING.md) for the full guidelines.

**Quick start:**
```bash
# Fork the repo, then:
git clone https://github.com/YOUR-USERNAME/packet-sniffer.git
cd packet-sniffer
git checkout -b feature/your-feature-name

# Make your changes, then:
git commit -m "feat: describe your change"
git push origin feature/your-feature-name
# Open a Pull Request on GitHub
```

**Code style:** Standard Java conventions, meaningful comments on complex logic, and tested changes before submission.

---
