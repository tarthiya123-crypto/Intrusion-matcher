"""
Python ctypes bridge to the compiled C Network Intrusion Pattern Matcher.
All core DSA algorithms (Aho-Corasick, djb2 HashTable, Deque, PortSet,
Merge-Sorted AlertList, and MinHeap) execute natively in C.
"""

from __future__ import annotations

import ctypes
import os
import platform
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent

MAX_PATTERN_LENGTH = 64
MAX_NAME_LENGTH = 50
MAX_KEY_LENGTH = 64
MAX_IP_LENGTH = 16

C_SOURCES = [
    "bridge.c",
    "trie.c",
    "queue.c",
    "aho.c",
    "hashtable.c",
    "behavior.c",
    "alerts.c",
    "heap.c",
    "analyzer.c",
    "report.c",
]


class BridgeSummary(ctypes.Structure):
    _fields_ = [
        ("lines_read", ctypes.c_int),
        ("lines_with_ip", ctypes.c_int),
        ("unique_ips", ctypes.c_int),
        ("pattern_count", ctypes.c_int),
        ("node_count", ctypes.c_int),
        ("alert_count", ctypes.c_int),
        ("signatures_loaded", ctypes.c_int),
        ("analyzed", ctypes.c_int),
        ("login_limit", ctypes.c_int),
        ("window_seconds", ctypes.c_int),
        ("port_limit", ctypes.c_int),
        ("top_k", ctypes.c_int),
    ]


class BridgeAlert(ctypes.Structure):
    _fields_ = [
        ("severity", ctypes.c_int),
        ("level", ctypes.c_char * 16),
        ("occurrences", ctypes.c_int),
        ("line_number", ctypes.c_int),
        ("ip", ctypes.c_char * MAX_IP_LENGTH),
        ("attack_type", ctypes.c_char * MAX_NAME_LENGTH),
        ("detail", ctypes.c_char * 96),
    ]


class BridgeAttackCount(ctypes.Structure):
    _fields_ = [
        ("attack_type", ctypes.c_char * MAX_KEY_LENGTH),
        ("count", ctypes.c_int),
    ]


class BridgeIpStat(ctypes.Structure):
    _fields_ = [
        ("ip", ctypes.c_char * MAX_IP_LENGTH),
        ("score", ctypes.c_int),
        ("signature_hits", ctypes.c_int),
        ("failed_login_total", ctypes.c_int),
        ("distinct_ports", ctypes.c_int),
        ("login_flagged", ctypes.c_int),
        ("scan_flagged", ctypes.c_int),
    ]


class BridgePattern(ctypes.Structure):
    _fields_ = [
        ("id", ctypes.c_int),
        ("name", ctypes.c_char * MAX_NAME_LENGTH),
        ("severity", ctypes.c_int),
        ("pattern", ctypes.c_char * MAX_PATTERN_LENGTH),
    ]


class BridgeTrieNode(ctypes.Structure):
    _fields_ = [
        ("id", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("fail_id", ctypes.c_int),
        ("dict_id", ctypes.c_int),
        ("output_count", ctypes.c_int),
        ("first_pattern_id", ctypes.c_int),
        ("edge_char", ctypes.c_char),
        ("parent_id", ctypes.c_int),
    ]


class BridgeTrieEdge(ctypes.Structure):
    _fields_ = [
        ("src_id", ctypes.c_int),
        ("dst_id", ctypes.c_int),
        ("ch", ctypes.c_char),
        ("is_fail", ctypes.c_int),
    ]


def _lib_path() -> Path:
    system = platform.system().lower()
    if "windows" in system:
        return BASE_DIR / "ids_bridge.dll"
    if "darwin" in system:
        return BASE_DIR / "libids_bridge.dylib"
    return BASE_DIR / "libids_bridge.so"


def ensure_bridge_compiled(force: bool = False) -> Path:
    """Compile ids_bridge shared library with gcc if missing or outdated."""
    lib_path = _lib_path()
    needs_build = force or not lib_path.exists()
    if not needs_build:
        lib_mtime = lib_path.stat().st_mtime
        for src in C_SOURCES + ["bridge.h", "common.h", "analyzer.h"]:
            src_path = BASE_DIR / src
            if src_path.exists() and src_path.stat().st_mtime > lib_mtime:
                needs_build = True
                break

    if needs_build:
        cmd = ["gcc", "-shared", "-O2", "-Wall", "-Wextra"]
        if platform.system().lower() != "windows":
            cmd.append("-fPIC")
        cmd.extend(C_SOURCES)
        cmd.extend(["-o", str(lib_path)])
        proc = subprocess.run(
            cmd,
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to compile C bridge:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
    return lib_path


def _load_library() -> ctypes.CDLL:
    lib_path = ensure_bridge_compiled()
    lib = ctypes.CDLL(str(lib_path))

    lib.bridge_create.argtypes = []
    lib.bridge_create.restype = ctypes.c_void_p

    lib.bridge_free.argtypes = [ctypes.c_void_p]
    lib.bridge_free.restype = None

    lib.bridge_load_signatures.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.bridge_load_signatures.restype = ctypes.c_int

    lib.bridge_analyze_log.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.bridge_analyze_log.restype = ctypes.c_int

    lib.bridge_set_settings.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
    ]
    lib.bridge_set_settings.restype = None

    lib.bridge_export_csv.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.bridge_export_csv.restype = ctypes.c_int

    lib.bridge_get_summary.argtypes = [ctypes.c_void_p, ctypes.POINTER(BridgeSummary)]
    lib.bridge_get_summary.restype = None

    lib.bridge_get_alerts.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgeAlert),
        ctypes.c_int,
    ]
    lib.bridge_get_alerts.restype = ctypes.c_int

    lib.bridge_get_attack_counts.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgeAttackCount),
        ctypes.c_int,
    ]
    lib.bridge_get_attack_counts.restype = ctypes.c_int

    lib.bridge_get_top_attackers.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgeIpStat),
        ctypes.c_int,
    ]
    lib.bridge_get_top_attackers.restype = ctypes.c_int

    lib.bridge_get_ip_stats.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgeIpStat),
        ctypes.c_int,
    ]
    lib.bridge_get_ip_stats.restype = ctypes.c_int

    lib.bridge_get_patterns.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgePattern),
        ctypes.c_int,
    ]
    lib.bridge_get_patterns.restype = ctypes.c_int

    lib.bridge_match_text.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(BridgePattern),
        ctypes.c_int,
    ]
    lib.bridge_match_text.restype = ctypes.c_int

    lib.bridge_get_trie_graph.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BridgeTrieNode),
        ctypes.c_int,
        ctypes.POINTER(BridgeTrieEdge),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.bridge_get_trie_graph.restype = ctypes.c_int

    return lib


def _dec(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


@dataclass
class AnalysisSnapshot:
    summary: Dict[str, int]
    alerts: List[Dict]
    attack_counts: List[Dict]
    top_attackers: List[Dict]
    ip_stats: List[Dict]
    patterns: List[Dict]
    trie_nodes: List[Dict]
    trie_edges: List[Dict]


class CIntrusionEngine:
    """Stateful wrapper around a C Analyzer* instance."""

    def __init__(self) -> None:
        self._lib = _load_library()
        self._handle = self._lib.bridge_create()
        if not self._handle:
            raise MemoryError("C analyzer_create() returned NULL")

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.bridge_free(self._handle)
            self._handle = None

    def __del__(self) -> None:
        self.close()

    def load_signatures(self, path: str | Path) -> int:
        res = self._lib.bridge_load_signatures(self._handle, str(path).encode("utf-8"))
        return int(res)

    def analyze_log(self, path: str | Path) -> int:
        res = self._lib.bridge_analyze_log(self._handle, str(path).encode("utf-8"))
        return int(res)

    def set_settings(
        self,
        login_limit: int,
        window_seconds: int,
        port_limit: int,
        top_k: int,
    ) -> None:
        self._lib.bridge_set_settings(
            self._handle,
            int(login_limit),
            int(window_seconds),
            int(port_limit),
            int(top_k),
        )

    def export_csv(self, path: str | Path) -> bool:
        return bool(self._lib.bridge_export_csv(self._handle, str(path).encode("utf-8")))

    def get_summary(self) -> Dict[str, int]:
        s = BridgeSummary()
        self._lib.bridge_get_summary(self._handle, ctypes.byref(s))
        return {
            "lines_read": s.lines_read,
            "lines_with_ip": s.lines_with_ip,
            "unique_ips": s.unique_ips,
            "pattern_count": s.pattern_count,
            "node_count": s.node_count,
            "alert_count": s.alert_count,
            "signatures_loaded": s.signatures_loaded,
            "analyzed": s.analyzed,
            "login_limit": s.login_limit,
            "window_seconds": s.window_seconds,
            "port_limit": s.port_limit,
            "top_k": s.top_k,
        }

    def get_alerts(self, max_count: int = 10000) -> List[Dict]:
        summary = self.get_summary()
        cap = max(summary["alert_count"], 1)
        cap = min(cap, max_count)
        buf = (BridgeAlert * cap)()
        n = self._lib.bridge_get_alerts(self._handle, buf, cap)
        return [
            {
                "severity": buf[i].severity,
                "level": _dec(buf[i].level),
                "occurrences": buf[i].occurrences,
                "line_number": buf[i].line_number,
                "ip": _dec(buf[i].ip),
                "attack_type": _dec(buf[i].attack_type),
                "detail": _dec(buf[i].detail),
            }
            for i in range(n)
        ]

    def get_attack_counts(self, max_count: int = 512) -> List[Dict]:
        buf = (BridgeAttackCount * max_count)()
        n = self._lib.bridge_get_attack_counts(self._handle, buf, max_count)
        rows = [
            {"attack_type": _dec(buf[i].attack_type), "count": buf[i].count}
            for i in range(n)
        ]
        rows.sort(key=lambda r: r["count"], reverse=True)
        return rows

    def get_top_attackers(self, max_count: int = 256) -> List[Dict]:
        buf = (BridgeIpStat * max_count)()
        n = self._lib.bridge_get_top_attackers(self._handle, buf, max_count)
        return [
            {
                "rank": i + 1,
                "ip": _dec(buf[i].ip),
                "score": buf[i].score,
                "signature_hits": buf[i].signature_hits,
                "failed_login_total": buf[i].failed_login_total,
                "distinct_ports": buf[i].distinct_ports,
                "login_flagged": bool(buf[i].login_flagged),
                "scan_flagged": bool(buf[i].scan_flagged),
            }
            for i in range(n)
        ]

    def get_ip_stats(self, max_count: int = 4096) -> List[Dict]:
        buf = (BridgeIpStat * max_count)()
        n = self._lib.bridge_get_ip_stats(self._handle, buf, max_count)
        rows = [
            {
                "ip": _dec(buf[i].ip),
                "score": buf[i].score,
                "signature_hits": buf[i].signature_hits,
                "failed_login_total": buf[i].failed_login_total,
                "distinct_ports": buf[i].distinct_ports,
                "login_flagged": bool(buf[i].login_flagged),
                "scan_flagged": bool(buf[i].scan_flagged),
            }
            for i in range(n)
        ]
        rows.sort(key=lambda r: (r["score"], r["signature_hits"], r["distinct_ports"]), reverse=True)
        return rows

    def get_patterns(self, max_count: int = 1024) -> List[Dict]:
        buf = (BridgePattern * max_count)()
        n = self._lib.bridge_get_patterns(self._handle, buf, max_count)
        rows = [
            {
                "id": buf[i].id,
                "name": _dec(buf[i].name),
                "severity": buf[i].severity,
                "pattern": _dec(buf[i].pattern),
            }
            for i in range(n)
        ]
        rows.sort(key=lambda r: r["id"])
        return rows

    def match_text(self, text: str, max_count: int = 64) -> List[Dict]:
        buf = (BridgePattern * max_count)()
        n = self._lib.bridge_match_text(
            self._handle, text.encode("utf-8", errors="replace"), buf, max_count
        )
        return [
            {
                "id": buf[i].id,
                "name": _dec(buf[i].name),
                "severity": buf[i].severity,
                "pattern": _dec(buf[i].pattern),
            }
            for i in range(n)
        ]

    def get_trie_graph(self) -> Tuple[List[Dict], List[Dict]]:
        summary = self.get_summary()
        max_nodes = max(summary["node_count"] + 16, 64)
        max_edges = max(max_nodes * 3, 256)
        n_buf = (BridgeTrieNode * max_nodes)()
        e_buf = (BridgeTrieEdge * max_edges)()
        n_out = ctypes.c_int(0)
        e_out = ctypes.c_int(0)
        ok = self._lib.bridge_get_trie_graph(
            self._handle,
            n_buf,
            max_nodes,
            e_buf,
            max_edges,
            ctypes.byref(n_out),
            ctypes.byref(e_out),
        )
        if not ok:
            return [], []
        nodes = [
            {
                "id": n_buf[i].id,
                "depth": n_buf[i].depth,
                "fail_id": n_buf[i].fail_id,
                "dict_id": n_buf[i].dict_id,
                "output_count": n_buf[i].output_count,
                "first_pattern_id": n_buf[i].first_pattern_id,
                "edge_char": n_buf[i].edge_char.decode("utf-8", errors="replace")
                if n_buf[i].edge_char != b"\x00"
                else "",
                "parent_id": n_buf[i].parent_id,
            }
            for i in range(n_out.value)
        ]
        edges = [
            {
                "src_id": e_buf[i].src_id,
                "dst_id": e_buf[i].dst_id,
                "ch": e_buf[i].ch.decode("utf-8", errors="replace")
                if e_buf[i].ch != b"\x00"
                else "",
                "is_fail": bool(e_buf[i].is_fail),
            }
            for i in range(e_out.value)
        ]
        return nodes, edges

    def snapshot(self) -> AnalysisSnapshot:
        trie_nodes, trie_edges = self.get_trie_graph()
        return AnalysisSnapshot(
            summary=self.get_summary(),
            alerts=self.get_alerts(),
            attack_counts=self.get_attack_counts(),
            top_attackers=self.get_top_attackers(),
            ip_stats=self.get_ip_stats(),
            patterns=self.get_patterns(),
            trie_nodes=trie_nodes,
            trie_edges=trie_edges,
        )


def run_c_analysis(
    sig_path: str | Path,
    log_path: str | Path,
    login_limit: int = 5,
    window_seconds: int = 60,
    port_limit: int = 10,
    top_k: int = 5,
) -> AnalysisSnapshot:
    """Run a complete C signature load + log analysis and return the snapshot."""
    engine = CIntrusionEngine()
    try:
        engine.set_settings(login_limit, window_seconds, port_limit, top_k)
        sig_count = engine.load_signatures(sig_path)
        if sig_count <= 0:
            raise ValueError(f"Failed to load signatures from {sig_path} (code={sig_count})")
        lines = engine.analyze_log(log_path)
        if lines < 0:
            raise ValueError(f"Failed to analyze log {log_path} (code={lines})")
        return engine.snapshot()
    finally:
        engine.close()
