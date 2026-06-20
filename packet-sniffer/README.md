# Network Packet Sniffer

A modular, real-time network traffic analysis tool built with **Java Swing**, **pcap4j**, and **FlatLaf**. Features AI-powered packet analysis, live traffic charts, intrusion detection, and database persistence.

---

## Features

### Core
- **Network Interface Selection** — Dynamically select available interfaces for monitoring
- **Real-Time Packet Capture** — Capture and display live network traffic
- **Detailed Packet Analysis** — Inspect headers, payloads, raw data, and length
- **Statistics Overview** — View received/dropped packet counts

### Advanced
- **🤖 AI Packet Explanation** — Send any packet to Google Gemini for plain-English analysis
- **📊 Live Traffic Charts** — Real-time packets/sec line chart and protocol distribution pie chart (JFreeChart)
- **🔍 BPF Packet Filtering** — Apply Berkeley Packet Filter expressions during live capture
- **🛡️ Intrusion Detection** — Automatic alerts for port scans, ARP spoofing, and DoS attacks
- **💾 SQLite Persistence** — All captured packets saved to database with full-text search
- **📤 Multi-Format Export** — Export captures as PCAP, CSV, or JSON
- **📂 PCAP File Import** — Open and replay saved `.pcap` files at 1x, 5x, or instant speed

---

## Installation

1. Clone or download this repository
2. Ensure **Java 11+** and **Npcap** (Windows) or **libpcap** (Linux/macOS) are installed
3. Open the project in **IntelliJ IDEA**:
   - `File > Open` → select the `packet-sniffer` folder
4. All dependencies are included in the `lib/` directory

---

## Running

### From IntelliJ
1. Locate `src/Main.java`
2. Press **Run** ▶️

### From Command Line
```bash
# Compile
javac -d out/production -cp "lib/*" src/*.java

# Run
java -cp "out/production;lib/*" com.first.src.Main
```

> **Note:** On Linux/macOS, use `:` instead of `;` as the classpath separator.

---

## Configuration

Edit `config.properties` in the project root:

```properties
# Gemini AI API Key
gemini.api.key=YOUR_KEY_HERE

# SQLite Database Path
db.path=packet_sniffer.db

# Threat Detection Thresholds
threat.portscan.threshold=10
threat.dos.threshold=200
```

---

## Dependencies

| Library | Version | Purpose |
|---------|---------|---------|
| pcap4j | 1.0 | Packet capture (wraps libpcap/Npcap) |
| FlatLaf | 3.5.2 | Modern Swing Look & Feel |
| JFreeChart | 1.5.4 | Live traffic charts |
| SQLite JDBC | 3.45.1.0 | Packet database persistence |
| JSON-java | 20240303 | JSON export support |

All JARs are located in the `lib/` directory.

---

## License

This project is licensed under the [Apache License 2.0](LICENSE).
