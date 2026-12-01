"""
Threat Overview — Executive SOC Dashboard powered by C backend results.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from ui_theme import (
    build_3d_threat_landscape,
    build_attack_bar_chart,
    build_severity_donut,
    get_active_snapshot,
)

cfg = st.session_state["engine_config"]

try:
    snap = get_active_snapshot()
except Exception as exc:
    st.error(f"Failed to run C analyzer: {exc}")
    st.stop()

summary = snap.summary
st.caption(
    f"Analyzing `{Path(cfg['log_path']).name}` against `{Path(cfg['sig_path']).name}` "
    "via compiled C Aho-Corasick + behavioral engine."
)

# KPI row
with st.container(horizontal=True):
    st.metric("Lines read", f"{summary['lines_read']:,}", border=True)
    st.metric("Lines with IP", f"{summary['lines_with_ip']:,}", border=True)
    st.metric("Unique IPs", f"{summary['unique_ips']:,}", border=True)
    st.metric("Alerts generated", f"{summary['alert_count']:,}", border=True)
    st.metric("Patterns / Trie nodes", f"{summary['pattern_count']} / {summary['node_count']}", border=True)

# 3D Threat Landscape + Top-K Attackers (from C MinHeap)
col_3d, col_top = st.columns([3, 2])

with col_3d:
    with st.container(border=True):
        st.subheader("3D threat landscape (per-IP telemetry)")
        st.caption(
            "Each point is an IP from `analyzer->ip_stats`: Signature Hits (X) × "
            "Distinct Ports (Y) × Failed Logins (Z), sized by suspicious score."
        )
        if snap.ip_stats:
            st.plotly_chart(build_3d_threat_landscape(snap.ip_stats))
        else:
            st.info("No IP addresses were observed in the selected log file.")

with col_top:
    with st.container(border=True):
        st.subheader(f"Top {summary['top_k']} attackers (C min-heap)")
        st.caption("Ranked natively in C using `heap_create` / `heap_offer` / `heap_get_sorted`.")
        if snap.top_attackers:
            top_df = pd.DataFrame(snap.top_attackers)
            top_df["flags"] = top_df.apply(
                lambda r: ", ".join(
                    flag
                    for flag, active in [
                        ("Port Scan", r["scan_flagged"]),
                        ("Failed-Login Flood", r["login_flagged"]),
                    ]
                    if active
                )
                or "Signature Match",
                axis=1,
            )
            st.dataframe(
                top_df[
                    [
                        "rank",
                        "ip",
                        "score",
                        "signature_hits",
                        "distinct_ports",
                        "failed_login_total",
                        "flags",
                    ]
                ],
                column_config={
                    "rank": st.column_config.NumberColumn("#", width="small"),
                    "ip": st.column_config.TextColumn("Source IP"),
                    "score": st.column_config.ProgressColumn(
                        "Score",
                        min_value=0,
                        max_value=max(int(top_df["score"].max()), 1),
                        format="%d",
                    ),
                    "signature_hits": st.column_config.NumberColumn("Sigs"),
                    "distinct_ports": st.column_config.NumberColumn("Ports"),
                    "failed_login_total": st.column_config.NumberColumn("Logins"),
                    "flags": st.column_config.TextColumn("Behavior"),
                },
                hide_index=True,
            )
        else:
            st.success("No suspicious IPs detected in this log.")

# Attack distribution & Severity breakdown
col_bar, col_pie = st.columns(2)

with col_bar:
    with st.container(border=True):
        st.subheader("Attack type counts (C hash table)")
        if snap.attack_counts:
            st.plotly_chart(build_attack_bar_chart(snap.attack_counts))
        else:
            st.info("No attack types recorded.")

with col_pie:
    with st.container(border=True):
        st.subheader("Alert severity distribution")
        if snap.alerts:
            st.plotly_chart(build_severity_donut(snap.alerts))
        else:
            st.info("No alerts generated for this log.")
