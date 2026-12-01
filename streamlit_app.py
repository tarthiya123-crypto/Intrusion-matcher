"""
Network Intrusion Pattern Matcher — Dark 3D Cybersecurity Dashboard
Entry point using st.navigation + ctypes C backend integration.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from ui_theme import DATA_DIR, get_active_snapshot, inject_cyber_theme

st.set_page_config(
    page_title="Intrusion Matcher SOC",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_cyber_theme()

if "engine_config" not in st.session_state:
    st.session_state["engine_config"] = {
        "sig_path": str(DATA_DIR / "signatures.txt"),
        "log_path": str(DATA_DIR / "sample.log"),
        "login_limit": 5,
        "window_seconds": 60,
        "port_limit": 10,
        "top_k": 5,
    }

pages = [
    st.Page("app_pages/overview.py", title="Threat overview", icon=":material/radar:"),
    st.Page("app_pages/alerts_forensics.py", title="Alerts & forensics", icon=":material/security:"),
    st.Page("app_pages/automaton_lab.py", title="Aho-Corasick lab", icon=":material/hub:"),
    st.Page("app_pages/settings.py", title="Engine & data", icon=":material/tune:"),
]

page = st.navigation(pages, position="top")

with st.sidebar:
    st.markdown("### :material/terminal: C engine telemetry")
    st.badge("Native C (ctypes)", icon=":material/memory:", color="blue")

    available_logs = sorted(DATA_DIR.glob("*.log"))
    log_options = [str(p) for p in available_logs]
    current_log = st.session_state["engine_config"]["log_path"]
    if current_log not in log_options and Path(current_log).exists():
        log_options.append(current_log)

    if log_options:
        selected_log = st.selectbox(
            "Active log file",
            options=log_options,
            index=log_options.index(current_log) if current_log in log_options else 0,
            format_func=lambda p: Path(p).name,
        )
        if selected_log != current_log:
            st.session_state["engine_config"]["log_path"] = selected_log
            st.rerun()

    try:
        snap = get_active_snapshot()
        s = snap.summary
        st.caption(
            f"Signatures: **{s['pattern_count']}** · Trie nodes: **{s['node_count']}**\n\n"
            f"Lines: **{s['lines_read']}** · Alerts: **{s['alert_count']}**"
        )
        st.caption(
            f"Thresholds: login ≥ `{s['login_limit']}`/{s['window_seconds']}s · "
            f"ports > `{s['port_limit']}` · top-K `{s['top_k']}`"
        )
    except Exception as exc:
        st.error(f"C backend error: {exc}")

st.title(f"{page.icon} {page.title}")
page.run()
