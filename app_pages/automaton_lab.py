"""
Aho-Corasick Automaton Lab — Live C aho_search() tester & 3D Trie/Failure-Link visualizer.
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui_theme import build_3d_trie_graph, get_active_snapshot, run_live_c_match

cfg = st.session_state["engine_config"]

try:
    snap = get_active_snapshot()
except Exception as exc:
    st.error(f"Failed to load automaton: {exc}")
    st.stop()

# Live C aho_search() Tester
with st.container(border=True):
    st.subheader("Live C `aho_search()` pattern matcher")
    st.caption(
        "Test arbitrary payloads against the compiled C Aho-Corasick automaton "
        "(equivalent to CLI menu option 7, with overlapping matches)."
    )

    preset_col, _ = st.columns([3, 1])
    with preset_col:
        preset = st.segmented_control(
            "Quick payload presets",
            options=[
                "Path Traversal",
                "SQL Injection",
                "XSS + Command",
                "Custom",
            ],
            default="Path Traversal",
        )

    preset_map = {
        "Path Traversal": "GET /a?file=../../etc/passwd",
        "SQL Injection": "GET /products?id=5 UNION SELECT username,password FROM users OR 1=1",
        "XSS + Command": "POST /uploads/cmd.php?c=/bin/sh&msg=<script>alert(1)</script>",
        "Custom": "",
    }

    default_text = preset_map.get(preset or "Custom", "")
    if "matcher_text" not in st.session_state or (preset and preset != "Custom"):
        if preset != "Custom":
            st.session_state["matcher_text"] = default_text

    payload = st.text_input(
        "Payload / log line to scan",
        key="matcher_text",
        placeholder="Type any HTTP request, SSH log, or payload...",
    )

    if payload:
        matches = run_live_c_match(cfg["sig_path"], payload)
        if matches:
            st.warning(f"C `aho_search()` detected **{len(matches)}** pattern match(es):")
            st.dataframe(
                pd.DataFrame(matches),
                column_config={
                    "id": st.column_config.NumberColumn("Pattern ID", width="small"),
                    "name": st.column_config.TextColumn("Attack Name"),
                    "severity": st.column_config.NumberColumn("Severity", width="small"),
                    "pattern": st.column_config.TextColumn("Matched Substring"),
                },
                hide_index=True,
            )
        else:
            st.success("No attack signatures matched this input.")

# 3D Aho-Corasick Trie & Failure Links
with st.container(border=True):
    top_left, top_right = st.columns([3, 1])
    with top_left:
        st.subheader("3D Aho-Corasick trie & BFS failure links")
        st.caption(
            f"Live structure of `analyzer->root` ({snap.summary['node_count']} nodes, "
            f"{len(snap.trie_edges)} edges) extracted directly from C."
        )
    with top_right:
        show_fail = st.toggle("Show BFS failure links", value=True)

    st.plotly_chart(build_3d_trie_graph(snap.trie_nodes, snap.trie_edges, show_fail_links=show_fail))

# Loaded Signatures Table
with st.container(border=True):
    st.subheader(f"Loaded attack signatures ({len(snap.patterns)})")
    if snap.patterns:
        st.dataframe(
            pd.DataFrame(snap.patterns),
            column_config={
                "id": st.column_config.NumberColumn("ID", width="small"),
                "name": st.column_config.TextColumn("Attack Name"),
                "severity": st.column_config.NumberColumn("Severity (1-5)", width="small"),
                "pattern": st.column_config.TextColumn("Lowercased Pattern"),
            },
            hide_index=True,
        )
