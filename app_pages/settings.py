"""
Engine Settings & Data Sources — Configure C thresholds, select or upload log/signature files.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from ui_theme import BASE_DIR, DATA_DIR, cached_c_analysis, get_active_snapshot

cfg = st.session_state["engine_config"]
UPLOAD_DIR = BASE_DIR / "data" / "uploads"

col_left, col_right = st.columns(2)

with col_left:
    with st.container(border=True):
        st.subheader("Detection thresholds (C `Analyzer` settings)")
        with st.form("c_settings_form"):
            login_limit = st.number_input(
                "Failed logins that raise a flag (`login_limit`)",
                min_value=1,
                max_value=1000,
                value=int(cfg["login_limit"]),
            )
            window_seconds = st.number_input(
                "Sliding time window in seconds (`window_seconds`)",
                min_value=1,
                max_value=86400,
                value=int(cfg["window_seconds"]),
            )
            port_limit = st.number_input(
                "Distinct ports allowed before port-scan flag (`port_limit`)",
                min_value=1,
                max_value=65535,
                value=int(cfg["port_limit"]),
            )
            top_k = st.number_input(
                "Top-K attackers for C min-heap (`top_k`)",
                min_value=1,
                max_value=100,
                value=int(cfg["top_k"]),
            )

            submitted = st.form_submit_button("Apply & re-run C analysis", type="primary")
            if submitted:
                cfg["login_limit"] = int(login_limit)
                cfg["window_seconds"] = int(window_seconds)
                cfg["port_limit"] = int(port_limit)
                cfg["top_k"] = int(top_k)
                cached_c_analysis.clear()
                st.success("Updated C engine thresholds and re-ran analysis.")
                st.rerun()

with col_right:
    with st.container(border=True):
        st.subheader("Data sources (logs & signatures)")
        sig_files = sorted(DATA_DIR.glob("*.txt"))
        log_files = sorted(DATA_DIR.glob("*.log"))
        if UPLOAD_DIR.exists():
            log_files.extend(sorted(UPLOAD_DIR.glob("*.log")))
            log_files.extend(sorted(UPLOAD_DIR.glob("*.txt")))

        sig_options = [str(p) for p in sig_files]
        log_options = [str(p) for p in log_files]

        sel_sig = st.selectbox(
            "Signature file",
            options=sig_options,
            index=sig_options.index(cfg["sig_path"]) if cfg["sig_path"] in sig_options else 0,
            format_func=lambda p: Path(p).name,
        )
        sel_log = st.selectbox(
            "Log file",
            options=log_options,
            index=log_options.index(cfg["log_path"]) if cfg["log_path"] in log_options else 0,
            format_func=lambda p: str(Path(p).relative_to(BASE_DIR)),
        )

        if st.button("Load selected files into C engine"):
            cfg["sig_path"] = sel_sig
            cfg["log_path"] = sel_log
            cached_c_analysis.clear()
            st.rerun()

        uploaded_log = st.file_uploader(
            "Or upload a custom `.log` / `.txt` file to analyze in C",
            type=["log", "txt"],
        )
        if uploaded_log is not None:
            UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            dest = UPLOAD_DIR / Path(uploaded_log.name).name
            dest.write_bytes(uploaded_log.getvalue())
            cfg["log_path"] = str(dest)
            cached_c_analysis.clear()
            st.success(f"Saved `{dest.name}` and analyzed with C backend.")
            st.rerun()

with st.container(border=True):
    st.subheader("Current C engine state")
    snap = get_active_snapshot()
    st.json(snap.summary)
