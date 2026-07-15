# Automated Threat Intelligence Perimeter Defense Pipeline

An automated, cross-environment incident response pipeline that parses live system network logs, queries cloud threat intelligence networks, curates dynamic network blocklists, and updates edge firewalls to block malicious actors at the perimeter in real time.

## 🏗️ Architecture Overview

The system utilizes a decoupled management-agent architecture to keep production environments fast and secure:

1. **Log Analysis Engine (Management Host):** A Python engine running on the host machine parses raw log telemetry files using regular expressions (`regex`) to extract unique IP indicators.
2. **Threat Contextualization Matrix:** Extracted IPs are evaluated against the **AbuseIPDB API**. Indicators with an abuse confidence score greater than or equal to 50% are triaged as active threats.
3. **HTTP Broadcast Layer:** An asynchronous internal web server transforms the curated threats into an active HTTP threat feed (`Blocklist.txt`) on Port 8000 over a VMware virtual network interface (`VMnet8`).
4. **Perimeter Enforcer (pfSense VM):** The edge firewall pulls the dynamic feed into an internal routing memory table (URL Table Alias) and enforces a strict WAN drop rule, completely shielding downstream client assets (Windows 10 VM) from network intrusion.

```text
┌─────────────────────────────────┐
│     MANAGEMENT HOST (Windows)   │ ──► Parses logs & queries AbuseIPDB API
│     └─► [main.py]               │ 
│     └─► [HTTP Server (8000)]    │ ──► Broadcasts dynamic feed over VMnet8
└────────────────┬────────────────┘
                 │
      (VMware Virtual Bridge)
                 │
┌────────────────▼────────────────┐
│      VMWARE VIRTUAL LAB         │
│  ┌───────────────────────────┐  │
│  │     pfSense Firewall      │  │ ──► Automatically ingests URL Table Feed
│  │  └─► [WAN Block Rule]     │  │ ──► Silently drops inbound matching packets
│  └─────────────┬─────────────┘  │
│                │ (Network Cutoff)
│  ┌─────────────▼─────────────┐  │
│  │      Windows 10 VM        │  │ ──► Safe & isolated production zone
│  └───────────────────────────┘  │
└─────────────────────────────────┘


🚀 Features
🔍 Regex-Driven Triage: Rapidly extracts network indicators out of messy, unstructured syslog files.

🧠 Live Threat Intelligence: Automates API queries against open-source threat databases to verify malicious reputation.

📡 Decoupled Delivery: Uses a lightweight HTTP distribution layer, eliminating the need for heavy database applications.

🛡️ Edge Isolation: Blocks threats at the edge interface, ensuring no malicious packets touch internal network hosts.


🛠️ Installation & Setup

1. Management Host Configuration
Clone the repository and install the standard network dependencies:

Bash
git clone [https://github.com/Tanish1026/Automated-thread-perimeter.git](https://github.com/Tanish1026/Automated-thread-perimeter.git)
cd Automated-thread-perimeter
pip install requests
Set up your cloud threat intelligence credentials in your local environment variables:

PowerShell
# Windows PowerShell
$env:MY_API="your_abuseipdb_api_key_here"

2. Run the Automation Pipeline
Execute the core parser engine to scan your logs and generate the threat indicators:

Bash
python main.py
Launch the network distribution broadcast host:

Bash
python -m http.server 8000

3. Edge Firewall Ingestion (pfSense)
Navigate to Firewall > Aliases > Add.

Set Type to URL Table (IPs).

Provide your host machine's dedicated interface link: http://<YOUR_VMNET8_IP>:8000/Blocklist.txt.

Navigate to Firewall > Rules > WAN and create a top-priority Block rule matching the source network alias.


📊 Pipeline Log Output Sample
Plaintext
Scanning local log files for network indicators...
Found 5 total IPs in log. (Isolated 4 unique IPs for analysis).

--- Launching Live Threat Contextualization Loop ---
Investigating IP: 8.8.8.8...
✅ IP 8.8.8.8 verified clean (Score: 0%). Skipping block action.
------------------------------------------------------------
Investigating IP: 185.220.101.5...
🚨 ALERT! Malicious activity confirmed for IP: 185.220.101.5
   [Threat Level] 100% Score | Country: Unknown Country | ISP: Artikel10 e.V.
------------------------------------------------------------

📄 Exported 1 bad IP(s) to 'Blocklist.txt' for pfSense ingestion.
All pipeline tasks successfully complete.


🛡️ Future Roadmap
[ ] Implement an active-tail log file listener using pointer indexing for real-time streaming parsing.

[ ] Integrate native pywin32 libraries to intercept kernel Windows Event Logs (Event ID 4625/5156).

[ ] Build multi-destination syndication for parallel firewalls
