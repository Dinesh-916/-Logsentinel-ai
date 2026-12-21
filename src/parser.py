import re
import random
from datetime import datetime, timedelta
import pandas as pd

SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
SSH_OK_RE = re.compile(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+)")
HTTP_RE = re.compile(r'nginx:\s+(\d+\.\d+\.\d+\.\d+)\s+-\s+(\S+)\s+"[A-Z]+\s+(\S+)\s+HTTP/[^"]+"\s+(\d{3})')


def generate_sample_logs(num_lines: int = 1200, seed: int = 42) -> list[str]:
    """Generate realistic baseline SSH/HTTP logs mixed with brute-force and scan attacks."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 21, 20, 0, 0)
    normal_ips = ["10.0.1.12", "10.0.1.25", "10.0.1.48", "172.16.0.9", "192.168.1.10"]
    users = ["appuser", "deploy", "admin", "ubuntu", "svc_monitor"]
    paths = ["/", "/health", "/api/v1/status", "/login", "/assets/app.js"]

    lines = []
    for i in range(num_lines):
        ts = (base_time + timedelta(seconds=i * 0.5)).strftime("%b %d %H:%M:%S")
        ip = rng.choice(normal_ips)
        user = rng.choice(users)
        if i % 3 == 0:
            lines.append(f"{ts} soc-node-01 sshd[1042]: Accepted publickey for {user} from {ip} port 51234 ssh2")
        else:
            path = rng.choice(paths)
            lines.append(f'{ts} soc-node-01 nginx: {ip} - {user} "GET {path} HTTP/1.1" 200 512')

    # Attack Cluster 1: SSH Brute Force (MITRE T1110)
    for k in range(145):
        ts = (base_time + timedelta(seconds=240 + (k * 0.35))).strftime("%b %d %H:%M:%S")
        u = rng.choice(["root", "admin", "postgres", "test"])
        lines.append(f"{ts} soc-node-01 sshd[2291]: Failed password for invalid user {u} from 192.168.1.45 port {40000 + k} ssh2")

    # Attack Cluster 2: Web Endpoint Enumeration (MITRE T1595)
    scan_paths = ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/api/v1/keys", "/etc/passwd"]
    for k in range(95):
        ts = (base_time + timedelta(seconds=310 + (k * 0.4))).strftime("%b %d %H:%M:%S")
        p = rng.choice(scan_paths)
        code = rng.choice([401, 403, 404])
        lines.append(f'{ts} soc-node-01 nginx: 185.220.101.88 - unknown "GET {p} HTTP/1.1" {code} 198')

    rng.shuffle(lines)
    return lines


def parse_logs(raw_lines: list[str]) -> pd.DataFrame:
    """Normalize raw sshd and Nginx log lines into a structured DataFrame."""
    records = []
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        ts_prefix = " ".join(line.split()[:3])

        m_fail = SSH_FAIL_RE.search(line)
        if m_fail:
            records.append({
                "timestamp": ts_prefix,
                "ip": m_fail.group(2),
                "user": m_fail.group(1),
                "event": "ssh_failed_login",
                "status": 401,
                "endpoint": "/ssh",
                "raw": line,
            })
            continue

        m_ok = SSH_OK_RE.search(line)
        if m_ok:
            records.append({
                "timestamp": ts_prefix,
                "ip": m_ok.group(2),
                "user": m_ok.group(1),
                "event": "ssh_success",
                "status": 200,
                "endpoint": "/ssh",
                "raw": line,
            })
            continue

        m_http = HTTP_RE.search(line)
        if m_http:
            ip, user, path, code_str = m_http.groups()
            code_int = int(code_str)
            records.append({
                "timestamp": ts_prefix,
                "ip": ip,
                "user": user,
                "event": "http_error" if code_int >= 400 else "http_ok",
                "status": code_int,
                "endpoint": path,
                "raw": line,
            })

    return pd.DataFrame(records)
