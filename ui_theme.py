"""
Shared dark-cyber 3D styling, Plotly figure builders, and cached C-engine helpers.
"""

from __future__ import annotations

import math
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

import plotly.graph_objects as go
import streamlit as st

from backend_ctypes import AnalysisSnapshot, CIntrusionEngine, run_c_analysis

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

SEVERITY_COLORS = {
    5: "#FF3366",  # CRITICAL - Neon Crimson
    4: "#FF8C42",  # HIGH - Cyber Amber/Orange
    3: "#FFB020",  # MEDIUM - Gold
    2: "#38BDF8",  # LOW - Sky Cyan
    1: "#10B981",  # INFO - Emerald
}

SEVERITY_LABELS = {
    5: "CRITICAL",
    4: "HIGH",
    3: "MEDIUM",
    2: "LOW",
    1: "INFO",
}

CYBER_CSS = """
<style>
/* Deep obsidian cyber mesh background */
.stApp {
    background:
        radial-gradient(circle at 12% 18%, rgba(0, 229, 255, 0.08) 0%, transparent 38%),
        radial-gradient(circle at 88% 12%, rgba(168, 85, 247, 0.08) 0%, transparent 36%),
        radial-gradient(circle at 75% 85%, rgba(255, 51, 102, 0.06) 0%, transparent 40%),
        linear-gradient(180deg, #050811 0%, #070C18 55%, #050811 100%);
}

/* 3D elevated glassmorphic cards for bordered containers and metrics */
[data-testid="stVerticalBlockBorderWrapper"],
[data-testid="stMetric"] {
    background: linear-gradient(145deg, rgba(14, 23, 44, 0.88), rgba(8, 13, 27, 0.94));
    border: 1px solid rgba(0, 229, 255, 0.16) !important;
    border-radius: 14px !important;
    box-shadow:
        0 14px 32px rgba(0, 0, 0, 0.55),
        0 0 18px rgba(0, 229, 255, 0.06),
        inset 0 1px 0 rgba(255, 255, 255, 0.06);
    transition: transform 0.22s ease, box-shadow 0.22s ease, border-color 0.22s ease;
}

[data-testid="stMetric"]:hover {
    transform: translateY(-3px) perspective(800px) rotateX(1.5deg);
    border-color: rgba(0, 229, 255, 0.42) !important;
    box-shadow:
        0 18px 38px rgba(0, 0, 0, 0.65),
        0 0 24px rgba(0, 229, 255, 0.14),
        inset 0 1px 0 rgba(255, 255, 255, 0.1);
}

/* Metric value neon accent */
[data-testid="stMetricValue"] {
    color: #E6EDF7;
    font-family: 'Space Grotesk', sans-serif;
    letter-spacing: -0.02em;
}

[data-testid="stMetricLabel"] {
    color: #8BA3C7;
    text-transform: uppercase;
    font-size: 0.74rem;
    letter-spacing: 0.08em;
}

/* Sidebar dark glass */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #070C18 0%, #0B1224 100%);
    border-right: 1px solid rgba(0, 229, 255, 0.14);
}

/* Neon accent on primary buttons */
.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #00E5FF 0%, #0284C7 100%);
    color: #040812;
    font-weight: 700;
    border: none;
    box-shadow: 0 6px 20px rgba(0, 229, 255, 0.28);
}

.stButton > button[kind="primary"]:hover {
    box-shadow: 0 8px 26px rgba(0, 229, 255, 0.45);
    transform: translateY(-1px);
}
</style>
"""


def inject_cyber_theme() -> None:
    st.markdown(CYBER_CSS, unsafe_allow_html=True)


@st.cache_data(show_spinner=False)
def cached_c_analysis(
    sig_path: str,
    log_path: str,
    login_limit: int,
    window_seconds: int,
    port_limit: int,
    top_k: int,
    sig_mtime: float,
    log_mtime: float,
) -> AnalysisSnapshot:
    # mtimes are part of the cache key so file edits invalidate automatically
    _ = (sig_mtime, log_mtime)
    return run_c_analysis(
        sig_path=sig_path,
        log_path=log_path,
        login_limit=login_limit,
        window_seconds=window_seconds,
        port_limit=port_limit,
        top_k=top_k,
    )


def get_active_snapshot() -> AnalysisSnapshot:
    cfg = st.session_state["engine_config"]
    sig_path = Path(cfg["sig_path"])
    log_path = Path(cfg["log_path"])
    sig_mtime = sig_path.stat().st_mtime if sig_path.exists() else 0.0
    log_mtime = log_path.stat().st_mtime if log_path.exists() else 0.0
    return cached_c_analysis(
        str(sig_path),
        str(log_path),
        cfg["login_limit"],
        cfg["window_seconds"],
        cfg["port_limit"],
        cfg["top_k"],
        sig_mtime,
        log_mtime,
    )


def run_live_c_match(sig_path: str, text: str) -> List[Dict]:
    engine = CIntrusionEngine()
    try:
        loaded = engine.load_signatures(sig_path)
        if loaded <= 0:
            return []
        return engine.match_text(text)
    finally:
        engine.close()


def export_c_csv(
    sig_path: str,
    log_path: str,
    login_limit: int,
    window_seconds: int,
    port_limit: int,
    top_k: int,
    out_csv_path: str,
) -> bool:
    engine = CIntrusionEngine()
    try:
        engine.set_settings(login_limit, window_seconds, port_limit, top_k)
        if engine.load_signatures(sig_path) <= 0:
            return False
        if engine.analyze_log(log_path) < 0:
            return False
        return engine.export_csv(out_csv_path)
    finally:
        engine.close()


def _base_3d_scene(x_title: str, y_title: str, z_title: str) -> dict:
    axis_style = dict(
        backgroundcolor="rgba(8, 14, 30, 0.85)",
        gridcolor="rgba(0, 229, 255, 0.14)",
        zerolinecolor="rgba(0, 229, 255, 0.30)",
        showbackground=True,
        color="#94A3B8",
        title_font=dict(color="#E2E8F0", size=12),
    )
    return dict(
        xaxis=dict(title=x_title, **axis_style),
        yaxis=dict(title=y_title, **axis_style),
        zaxis=dict(title=z_title, **axis_style),
        bgcolor="rgba(0, 0, 0, 0)",
        camera=dict(eye=dict(x=1.55, y=1.55, z=1.15)),
    )


def build_3d_threat_landscape(ip_stats: List[Dict]) -> go.Figure:
    """3D scatter of all observed IPs from C analyzer->ip_stats."""
    fig = go.Figure()
    if not ip_stats:
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            height=460,
        )
        return fig

    categories = {
        "Port Scan": {"color": "#FF3366", "items": []},
        "Brute Force": {"color": "#FF8C42", "items": []},
        "Signature Hit": {"color": "#FFB020", "items": []},
        "Benign": {"color": "#00E5FF", "items": []},
    }

    for row in ip_stats:
        if row["scan_flagged"]:
            cat = "Port Scan"
        elif row["login_flagged"]:
            cat = "Brute Force"
        elif row["signature_hits"] > 0:
            cat = "Signature Hit"
        else:
            cat = "Benign"
        categories[cat]["items"].append(row)

    for cat_name, bundle in categories.items():
        items = bundle["items"]
        if not items:
            continue
        x = [r["signature_hits"] for r in items]
        y = [r["distinct_ports"] for r in items]
        z = [r["failed_login_total"] for r in items]
        sizes = [max(9, min(28, 9 + r["score"] * 1.4)) for r in items]
        texts = [
            (
                f"<b>{r['ip']}</b><br>"
                f"Status: {cat_name}<br>"
                f"Suspicious Score: {r['score']}<br>"
                f"Signature Hits: {r['signature_hits']}<br>"
                f"Distinct Ports: {r['distinct_ports']}<br>"
                f"Failed Logins: {r['failed_login_total']}"
            )
            for r in items
        ]
        fig.add_trace(
            go.Scatter3d(
                x=x,
                y=y,
                z=z,
                mode="markers+text" if cat_name != "Benign" else "markers",
                text=[r["ip"] for r in items] if cat_name != "Benign" else None,
                textposition="top center",
                textfont=dict(size=10, color="#E2E8F0"),
                name=cat_name,
                hovertext=texts,
                hoverinfo="text",
                marker=dict(
                    size=sizes,
                    color=bundle["color"],
                    opacity=0.92,
                    line=dict(color="#FFFFFF", width=0.8),
                ),
            )
        )

    fig.update_layout(
        scene=_base_3d_scene("Signature Hits", "Distinct Ports", "Failed Logins"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=0, r=0, t=10, b=0),
        height=460,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.01,
            xanchor="left",
            x=0.0,
            font=dict(color="#CBD5E1"),
            bgcolor="rgba(0,0,0,0)",
        ),
    )
    return fig


def build_3d_alert_space(alerts: List[Dict]) -> go.Figure:
    """3D scatter of C merge-sorted alerts: Line # x Severity x Occurrences."""
    fig = go.Figure()
    if not alerts:
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=430)
        return fig

    for sev in sorted(SEVERITY_COLORS.keys(), reverse=True):
        subset = [a for a in alerts if a["severity"] == sev]
        if not subset:
            continue
        fig.add_trace(
            go.Scatter3d(
                x=[a["line_number"] for a in subset],
                y=[a["severity"] for a in subset],
                z=[a["occurrences"] for a in subset],
                mode="markers",
                name=f"{SEVERITY_LABELS[sev]} (S{sev})",
                hovertext=[
                    (
                        f"<b>{a['attack_type']}</b> ({a['level']})<br>"
                        f"IP: {a['ip']}<br>"
                        f"Log Line: {a['line_number']}<br>"
                        f"Occurrences: {a['occurrences']}<br>"
                        f"Detail: {a['detail']}"
                    )
                    for a in subset
                ],
                hoverinfo="text",
                marker=dict(
                    size=[max(7, min(20, 6 + a["occurrences"] * 1.5)) for a in subset],
                    color=SEVERITY_COLORS[sev],
                    opacity=0.9,
                    line=dict(color="#E2E8F0", width=0.6),
                ),
            )
        )

    fig.update_layout(
        scene=_base_3d_scene("Log Line #", "Severity (1-5)", "Attack Occurrences"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=0, r=0, t=10, b=0),
        height=430,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.01,
            font=dict(color="#CBD5E1"),
            bgcolor="rgba(0,0,0,0)",
        ),
    )
    return fig


def build_3d_trie_graph(
    trie_nodes: List[Dict],
    trie_edges: List[Dict],
    show_fail_links: bool = True,
) -> go.Figure:
    """3D visualization of the actual C Aho-Corasick trie & failure links."""
    fig = go.Figure()
    if not trie_nodes:
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=520)
        return fig

    by_depth = defaultdict(list)
    for n in trie_nodes:
        by_depth[n["depth"]].append(n)

    coords: Dict[int, tuple] = {}
    for depth, group in sorted(by_depth.items()):
        if depth == 0:
            coords[group[0]["id"]] = (0.0, 0.0, 0.0)
            continue
        radius = 1.6 * depth
        count = len(group)
        for idx, node in enumerate(group):
            angle = (2.0 * math.pi * idx) / max(count, 1)
            x = radius * math.cos(angle)
            y = radius * math.sin(angle)
            z = -float(depth) * 1.4
            coords[node["id"]] = (x, y, z)

    # Goto edges
    gx, gy, gz = [], [], []
    fx, fy, fz = [], [], []
    for e in trie_edges:
        if e["src_id"] not in coords or e["dst_id"] not in coords:
            continue
        x0, y0, z0 = coords[e["src_id"]]
        x1, y1, z1 = coords[e["dst_id"]]
        if e["is_fail"]:
            if show_fail_links:
                fx.extend([x0, x1, None])
                fy.extend([y0, y1, None])
                fz.extend([z0, z1, None])
        else:
            gx.extend([x0, x1, None])
            gy.extend([y0, y1, None])
            gz.extend([z0, z1, None])

    if gx:
        fig.add_trace(
            go.Scatter3d(
                x=gx,
                y=gy,
                z=gz,
                mode="lines",
                name="Goto Transitions",
                line=dict(color="rgba(0, 229, 255, 0.48)", width=2.5),
                hoverinfo="none",
            )
        )

    if show_fail_links and fx:
        fig.add_trace(
            go.Scatter3d(
                x=fx,
                y=fy,
                z=fz,
                mode="lines",
                name="Failure Links (BFS)",
                line=dict(color="rgba(255, 51, 102, 0.55)", width=1.8, dash="dot"),
                hoverinfo="none",
            )
        )

    # Separate root, accepting (output_count > 0), and internal nodes
    buckets = {
        "Root (Node 0)": {"color": "#FFFFFF", "size": 11, "nodes": []},
        "Accepting State (Pattern End)": {"color": "#FF3366", "size": 9, "nodes": []},
        "Trie State": {"color": "#38BDF8", "size": 5, "nodes": []},
    }
    for n in trie_nodes:
        if n["id"] == 0:
            buckets["Root (Node 0)"]["nodes"].append(n)
        elif n["output_count"] > 0:
            buckets["Accepting State (Pattern End)"]["nodes"].append(n)
        else:
            buckets["Trie State"]["nodes"].append(n)

    for label, b in buckets.items():
        if not b["nodes"]:
            continue
        fig.add_trace(
            go.Scatter3d(
                x=[coords[n["id"]][0] for n in b["nodes"]],
                y=[coords[n["id"]][1] for n in b["nodes"]],
                z=[coords[n["id"]][2] for n in b["nodes"]],
                mode="markers",
                name=label,
                hovertext=[
                    (
                        f"<b>Node {n['id']}</b> (depth {n['depth']})<br>"
                        f"Edge char: '{n['edge_char'] or 'ROOT'}'<br>"
                        f"Parent: {n['parent_id']}<br>"
                        f"Fail -> {n['fail_id']}<br>"
                        f"DictLink -> {n['dict_id']}<br>"
                        f"Outputs: {n['output_count']}"
                        + (
                            f" (first pattern ID: {n['first_pattern_id']})"
                            if n["first_pattern_id"] > 0
                            else ""
                        )
                    )
                    for n in b["nodes"]
                ],
                hoverinfo="text",
                marker=dict(
                    size=b["size"],
                    color=b["color"],
                    opacity=0.95,
                    line=dict(color="#0F172A", width=0.6),
                ),
            )
        )

    fig.update_layout(
        scene=_base_3d_scene("X", "Y", "Trie Depth"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=0, r=0, t=10, b=0),
        height=520,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.01,
            font=dict(color="#CBD5E1"),
            bgcolor="rgba(0,0,0,0)",
        ),
    )
    return fig


def build_attack_bar_chart(attack_counts: List[Dict]) -> go.Figure:
    fig = go.Figure()
    if not attack_counts:
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=340)
        return fig

    ordered = sorted(attack_counts, key=lambda r: r["count"])
    fig.add_trace(
        go.Bar(
            x=[r["count"] for r in ordered],
            y=[r["attack_type"] for r in ordered],
            orientation="h",
            marker=dict(
                color=[r["count"] for r in ordered],
                colorscale=[[0, "#0284C7"], [0.5, "#00E5FF"], [1, "#FF3366"]],
                line=dict(color="rgba(255,255,255,0.2)", width=0.8),
            ),
            text=[r["count"] for r in ordered],
            textposition="outside",
            textfont=dict(color="#E2E8F0"),
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=24, t=10, b=10),
        height=340,
        xaxis=dict(
            title="Detections",
            gridcolor="rgba(148, 163, 184, 0.12)",
            color="#94A3B8",
        ),
        yaxis=dict(color="#E2E8F0"),
    )
    return fig


def build_severity_donut(alerts: List[Dict]) -> go.Figure:
    counts = defaultdict(int)
    for a in alerts:
        counts[a["severity"]] += 1

    fig = go.Figure()
    if not counts:
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=340)
        return fig

    sevs = sorted(counts.keys(), reverse=True)
    fig.add_trace(
        go.Pie(
            labels=[f"{SEVERITY_LABELS[s]} (S{s})" for s in sevs],
            values=[counts[s] for s in sevs],
            hole=0.62,
            marker=dict(
                colors=[SEVERITY_COLORS[s] for s in sevs],
                line=dict(color="#060A14", width=2),
            ),
            textfont=dict(color="#F8FAFC"),
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=10, b=10),
        height=340,
        legend=dict(font=dict(color="#CBD5E1"), bgcolor="rgba(0,0,0,0)"),
        annotations=[
            dict(
                text=f"<b>{len(alerts)}</b><br>Alerts",
                x=0.5,
                y=0.5,
                font=dict(size=16, color="#E2E8F0"),
                showarrow=False,
            )
        ],
    )
    return fig
