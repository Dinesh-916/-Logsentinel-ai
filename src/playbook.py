def build_playbook(row) -> dict:
    """Map an anomalous IP row to a MITRE ATT&CK technique and Linux firewall command."""
    ip = str(row["ip"])
    failed_ssh = int(row["failed_ssh"])
    http_4xx = int(row["http_4xx"])
    anomaly_score = float(row["anomaly_score"])

    if failed_ssh >= http_4xx:
        return {
            "ip": ip,
            "severity": "CRITICAL",
            "mitre_id": "T1110",
            "tactic": "Credential Access — SSH Brute-Force",
            "summary": f"Detected {failed_ssh} failed SSH login attempts from {ip} (anomaly score: {anomaly_score}).",
            "block_cmd": f"sudo ufw deny from {ip} to any port 22",
            "alt_cmd": f"sudo iptables -A INPUT -s {ip} -p tcp --dport 22 -j DROP",
        }

    return {
        "ip": ip,
        "severity": "CRITICAL",
        "mitre_id": "T1595",
        "tactic": "Reconnaissance — Web Endpoint Scanning",
        "summary": f"Detected {http_4xx} HTTP 4xx probing responses from {ip} (anomaly score: {anomaly_score}).",
        "block_cmd": f"sudo iptables -A INPUT -s {ip} -j DROP",
        "alt_cmd": f"sudo ufw deny from {ip}",
    }
