"""
Alerts & Forensics — Inspect C merge-sorted AlertList, per-IP PortSet/Deque stats,
3D alert correlation space, and export CSV via C export_csv().
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from ui_theme import BASE_DIR, build_3d_alert_space, export_c_csv, get_active_snapshot

cfg = st.session_state["engine_config"]

try:
    snap = get_active_snapshot()
except Exception as exc:
    st.error(f"Failed to load analysis: {exc}")
    st.stop()

alerts = snap.alerts
ip_stats = snap.ip_stats

# 3D Alert Correlation Space
with st.container(border=True):
    st.subheader("3D alert correlation space")
    st.caption(
        "Alerts from C `AlertList` (merge-sorted by severity, then occurrences) "
        "plotted across Log Line # (X), Severity 1–5 (Y), and Attack Occurrences (Z)."
    )
    if alerts:
        st.plotly_chart(build_3d_alert_space(alerts))
    else:
        st.info("No alerts in the current log analysis.")

# Filterable Alerts Table + C CSV Export
with st.container(border=True):
    header_col, export_col = st.columns([3, 1])
    with header_col:
        st.subheader(f"Sorted security alerts ({len(alerts)})")
    with export_col:
        csv_out_path = BASE_DIR / "report.csv"
        if st.button("Generate C CSV report", icon=":material/download:", type="primary"):
            ok = export_c_csv(
                cfg["sig_path"],
                cfg["log_path"],
                cfg["login_limit"],
                cfg["window_seconds"],
                cfg["port_limit"],
                cfg["top_k"],
                str(csv_out_path),
            )
            if ok and csv_out_path.exists():
                st.session_state["last_csv_bytes"] = csv_out_path.read_bytes()
                st.success(f"Exported via C `export_csv()` to `{csv_out_path.name}`.")
            else:
                st.error("C `export_csv()` failed.")

    if "last_csv_bytes" in st.session_state:
        st.download_button(
            "Download report.csv",
            data=st.session_state["last_csv_bytes"],
            file_name="report.csv",
            mime="text/csv",
            icon=":material/file_download:",
        )

    if alerts:
        df_alerts = pd.DataFrame(alerts)
        f1, f2, f3 = st.columns(3)
        with f1:
            levels = sorted(df_alerts["level"].unique().tolist())
            sel_levels = st.pills("Severity level", levels, selection_mode="multi", default=levels)
        with f2:
            types = sorted(df_alerts["attack_type"].unique().tolist())
            sel_types = st.multiselect("Attack type", types, default=types)
        with f3:
            ip_query = st.text_input("Filter by IP or detail", placeholder="e.g. 203.0.113.7")

        filtered = df_alerts[
            df_alerts["level"].isin(sel_levels or levels)
            & df_alerts["attack_type"].isin(sel_types or types)
        ]
        if ip_query.strip():
            q = ip_query.strip().lower()
            filtered = filtered[
                filtered["ip"].str.lower().str.contains(q)
                | filtered["detail"].str.lower().str.contains(q)
            ]

        st.dataframe(
            filtered[
                [
                    "severity",
                    "level",
                    "line_number",
                    "ip",
                    "attack_type",
                    "occurrences",
                    "detail",
                ]
            ],
            column_config={
                "severity": st.column_config.NumberColumn("Sev", width="small"),
                "level": st.column_config.TextColumn("Level", width="small"),
                "line_number": st.column_config.NumberColumn("Line #", width="small"),
                "ip": st.column_config.TextColumn("Source IP"),
                "attack_type": st.column_config.TextColumn("Attack Type"),
                "occurrences": st.column_config.NumberColumn("Total Hits", width="small"),
                "detail": st.column_config.TextColumn("Matched Pattern / Detail"),
            },
            hide_index=True,
        )
    else:
        st.info("No alerts to display.")

# Per-IP Behavioral Telemetry
with st.container(border=True):
    st.subheader(f"Per-IP behavioral telemetry ({len(ip_stats)} unique IPs)")
    st.caption(
        "Tracked in C `analyzer->ip_stats` hash table using `Deque` (failed-login sliding window) "
        "and `PortSet` (separate-chaining hash set)."
    )
    if ip_stats:
        ip_df = pd.DataFrame(ip_stats)
        st.dataframe(
            ip_df,
            column_config={
                "ip": st.column_config.TextColumn("IP Address"),
                "score": st.column_config.NumberColumn("Suspicious Score"),
                "signature_hits": st.column_config.NumberColumn("Signature Hits"),
                "failed_login_total": st.column_config.NumberColumn("Failed Logins"),
                "distinct_ports": st.column_config.NumberColumn("Distinct Ports"),
                "login_flagged": st.column_config.CheckboxColumn("Login Flood"),
                "scan_flagged": st.column_config.CheckboxColumn("Port Scan"),
            },
            hide_index=True,
        )
    else:
        st.info("No IPs recorded in this log.")

# Raw Log Preview
with st.expander("View raw log lines", icon=":material/description:"):
    log_path = Path(cfg["log_path"])
    if log_path.exists():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        numbered = "\n".join(f"{idx:4d} | {line}" for idx, line in enumerate(lines[:300], start=1))
        st.code(numbered or "(empty log file)", language="text")
        if len(lines) > 300:
            st.caption(f"Showing first 300 of {len(lines)} lines.")
