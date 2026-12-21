# -Logsentinel-ai
# 🛡️ LogSentinel AI — Automated SOC Log Triage & Threat Hunting

**Team CHUP** | **Dinesh Kumar Reddy Poreddy**  
*CREC Tirupati — Department of CSE (Artificial Intelligence)*  
*Built for Hacksphere — Chennai Institute of Technology (Cybersecurity & AI Track)*

---

## Overview
**LogSentinel AI** is a lightweight Security Operations Center (SOC) triage assistant that ingests raw Linux `sshd` authentication logs and `Nginx` HTTP access logs, isolates anomalous IP clusters using unsupervised **Isolation Forest** outlier detection, and generates **MITRE ATT&CK** incident playbooks with copy-ready Linux firewall containment rules (`ufw` / `iptables`).

## Key Features
* **Multi-Protocol Log Normalization:** Parses unstructured `sshd` and `Nginx` log streams into per-IP behavioral telemetry (`total_events`, `failed_ssh`, `http_4xx`, `unique_endpoints`, `error_ratio`).
* **Hybrid Anomaly Detection:** Combines Scikit-learn `IsolationForest` statistical scoring with deterministic burst thresholds to filter out routine baseline traffic before triage.
* **Actionable MITRE ATT&CK Playbooks:** Maps flagged IPs to **MITRE T1110 (Brute Force)** and **MITRE T1595 (Active Scanning)** with ready-to-run `ufw` and `iptables` block commands.
* **Interactive SOC Dashboard:** Built with **Streamlit** and **Plotly Express**, supporting both built-in attack simulations and custom `.log` / `.txt` file uploads.

## Repository Structure
```text
logsentinel-ai/
├── app.py                  # Main Streamlit SOC dashboard & UI
├── src/
│   ├── parser.py           # Regex log parser & attack traffic simulator
│   ├── detector.py         # Per-IP feature engineering & Isolation Forest model
│   └── playbook.py         # MITRE ATT&CK classification & firewall rule generator
├── requirements.txt        # Python dependencies
└── README.md               # Project documentation
```

## Quickstart
```bash
git clone https://github.com
cd logsentinel-ai
pip install -r requirements.txt
streamlit run app.py
```

## Live Benchmark Results
* **Parsed Volume:** 1,440 log entries across 7 unique source IPs in `< 1.5 seconds`
* **Noise Filtered:** 5 normal baseline hosts excluded automatically
* **Threats Isolated:**
  * `192.168.1.45` — 145 failed SSH logins (**MITRE T1110**)
  * `185.220.101.88` — 95 HTTP 4xx endpoint probes (**MITRE T1595**)
