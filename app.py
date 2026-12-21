import pandas as pd
import plotly.express as px
import streamlit as st

from src.detector import detect_anomalies
from src.parser import generate_sample_logs, parse_logs
from src.playbook import build_playbook

st.set_page_config(page_title="LogSentinel AI | Team CHUP", page_icon="🛡️", layout="wide")

st.title("🛡️ LogSentinel AI — Automated SOC Log Triage & Threat Hunting")
st.caption("Team CHUP (Dinesh Kumar Reddy Poreddy — CREC Tirupati)  |  Hacksphere Submission")

with st.sidebar:
    st.header("Log Input Source")
    source_mode = st.radio(
        "Choose log stream:",
        ["Built-in Attack Simulation (1,440 lines)", "Upload Custom .log / .txt File"],
    )
    uploaded_file = st.file_uploader("Upload server log file", type=["log", "txt"])

if source_mode == "Upload Custom .log / .txt File" and uploaded_file is not None:
    raw_lines = uploaded_file.getvalue().decode("utf-8", errors="ignore").splitlines()
else:
    raw_lines = generate_sample_logs(1200)

df_logs = parse_logs(raw_lines)
if df_logs.empty:
    st.warning("No matching sshd or Nginx log lines found.")
    st.stop()

df_ips = detect_anomalies(df_logs)
flagged = df_ips[df_ips["is_anomalous"]]

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Log Lines Parsed", f"{len(df_logs):,}")
c2.metric("Unique Source IPs", f"{len(df_ips):,}")
c3.metric("Flagged Anomalous IPs", f"{len(flagged):,}")
c4.metric("Normal IPs Filtered", f"{max(0, len(df_ips) - len(flagged)):,}")

left, right = st.columns([1.2, 1])
with left:
    st.subheader("IP Activity vs. Anomaly Score")
    fig_scatter = px.scatter(
        df_ips,
        x="total_events",
        y="anomaly_score",
        size="total_events",
        color="is_anomalous",
        hover_name="ip",
        color_discrete_map={True: "#EF4444", False: "#38BDF8"},
    )
    st.plotly_chart(fig_scatter, use_container_width=True)

with right:
    st.subheader("Parsed Event Distribution")
    ev = df_logs["event"].value_counts().reset_index()
    ev.columns = ["event", "count"]
    fig_bar = px.bar(ev, x="event", y="count", color="event")
    st.plotly_chart(fig_bar, use_container_width=True)

st.subheader("🚨 AI Incident Triage & Containment Playbooks")
for _, row in flagged.iterrows():
    pb = build_playbook(row)
    with st.container(border=True):
        st.markdown(f"### `{pb['ip']}` — {pb['tactic']} (`MITRE {pb['mitre_id']}`)")
        st.write(
            f"**Severity:** `{pb['severity']}` | "
            f"**Anomaly Score:** `{row['anomaly_score']}` | "
            f"**Failed SSH:** `{int(row['failed_ssh'])}` | "
            f"**HTTP 4xx:** `{int(row['http_4xx'])}`"
        )
        st.write(pb["summary"])
        st.code(pb["block_cmd"], language="bash")
        st.code(pb["alt_cmd"], language="bash")

with st.expander("Inspect Parsed Log Events"):
    st.dataframe(df_logs.head(200), use_container_width=True)
