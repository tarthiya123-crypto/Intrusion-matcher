"""Local HTTP API and production static-file server for the React dashboard."""

from __future__ import annotations

import json
import mimetypes
import os
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from backend_ctypes import CIntrusionEngine, run_c_analysis

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DIST_DIR = BASE_DIR / "dist"
CONFIG = {
    "signature": "signatures.txt",
    "log": "sample.log",
    "thresholds": {
        "login_limit": 5,
        "window_seconds": 60,
        "port_limit": 10,
        "top_k": 5,
    },
}
CONFIG_LOCK = threading.RLock()
MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def _available_files(directory: Path, suffixes: tuple[str, ...]) -> list[Path]:
    files = [path for path in directory.iterdir() if path.is_file() and path.suffix.lower() in suffixes]
    return sorted(files, key=lambda path: path.name.lower())


def _file_path(name: str, suffixes: tuple[str, ...], include_uploads: bool = False) -> Path:
    if not name or Path(name).name != name or Path(name).suffix.lower() not in suffixes:
        raise ValueError("Choose a supported file from the data directory.")
    locations = [DATA_DIR]
    if include_uploads:
        locations.append(UPLOAD_DIR)
    for location in locations:
        candidate = location / name
        if candidate.is_file():
            return candidate
    raise ValueError(f"File not found: {name}")


def _config_payload() -> dict:
    logs = _available_files(DATA_DIR, (".log",))
    if UPLOAD_DIR.exists():
        logs.extend(_available_files(UPLOAD_DIR, (".log", ".txt")))
    signatures = _available_files(DATA_DIR, (".txt",))
    with CONFIG_LOCK:
        return {
            "log": CONFIG["log"],
            "signature": CONFIG["signature"],
            "thresholds": dict(CONFIG["thresholds"]),
            "logs": [path.name for path in logs],
            "signatures": [path.name for path in signatures],
        }


def _analysis_payload() -> dict:
    with CONFIG_LOCK:
        config = {
            "signature": CONFIG["signature"],
            "log": CONFIG["log"],
            "thresholds": dict(CONFIG["thresholds"]),
        }
    signatures = _file_path(config["signature"], (".txt",))
    log = _file_path(config["log"], (".log", ".txt"), include_uploads=True)
    snapshot = run_c_analysis(
        signatures,
        log,
        config["thresholds"]["login_limit"],
        config["thresholds"]["window_seconds"],
        config["thresholds"]["port_limit"],
        config["thresholds"]["top_k"],
    )
    payload = snapshot.__dict__
    payload["config"] = config
    payload["log_name"] = log.name
    payload["updated_at"] = datetime.now().astimezone().isoformat()
    payload["raw_log"] = log.read_text(encoding="utf-8", errors="replace").splitlines()[:300]
    return payload


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "IntrusionMatcher/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def end_headers(self) -> None:
        origin = self.headers.get("Origin", "")
        allowed_origins = {
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        }
        if origin in allowed_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin in {
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        }

    def do_OPTIONS(self) -> None:
        if not self._origin_allowed():
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(204)
        self.end_headers()

    def _json(self, value: object, status: int = 200) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_UPLOAD_BYTES * 6 + 65536:
            raise ValueError("Request body exceeds the 5 MB upload limit.")
        value = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object.")
        return value

    def do_GET(self) -> None:
        if not self._origin_allowed():
            self._json({"error": "Requests from this origin are not allowed."}, 403)
            return
        route = urlparse(self.path).path
        try:
            if route == "/api/config":
                self._json(_config_payload())
            elif route == "/api/analysis":
                self._json(_analysis_payload())
            elif route == "/api/export":
                with CONFIG_LOCK:
                    config = dict(CONFIG)
                    config["thresholds"] = dict(CONFIG["thresholds"])
                engine = CIntrusionEngine()
                try:
                    engine.set_settings(**config["thresholds"])
                    sig_count = engine.load_signatures(str(_file_path(config["signature"], (".txt",))))
                    if sig_count <= 0:
                        raise RuntimeError(f"Could not load signatures (code={sig_count}).")
                    line_count = engine.analyze_log(
                        str(_file_path(config["log"], (".log", ".txt"), include_uploads=True))
                    )
                    if line_count < 0:
                        raise RuntimeError(f"Could not analyze the selected log (code={line_count}).")
                    with tempfile.NamedTemporaryFile(suffix=".csv", delete=False, dir=BASE_DIR) as output:
                        csv_path = Path(output.name)
                    try:
                        if not engine.export_csv(csv_path):
                            raise RuntimeError("The C engine could not export the report.")
                        body = csv_path.read_bytes()
                    finally:
                        csv_path.unlink(missing_ok=True)
                finally:
                    engine.close()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="intrusion-report.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif route.startswith("/api/"):
                self._json({"error": "API route not found."}, 404)
            else:
                self._static_file(route)
        except (ValueError, json.JSONDecodeError) as exc:
            self._json({"error": str(exc)}, 400)
        except Exception as exc:
            self._json({"error": str(exc)}, 500)

    def do_POST(self) -> None:
        if not self._origin_allowed():
            self._json({"error": "Requests from this origin are not allowed."}, 403)
            return
        route = urlparse(self.path).path
        try:
            data = self._body()
            if route == "/api/config":
                current = _config_payload()
                signature = data.get("signature", CONFIG["signature"])
                log = data.get("log", CONFIG["log"])
                thresholds = data.get("thresholds", CONFIG["thresholds"])
                if signature not in current["signatures"]:
                    raise ValueError("Select a signature file from the available list.")
                if log not in current["logs"]:
                    raise ValueError("Select a log file from the available list.")
                if not isinstance(thresholds, dict):
                    raise ValueError("Thresholds must be an object.")
                bounds = {
                    "login_limit": (1, 1000),
                    "window_seconds": (1, 86400),
                    "port_limit": (1, 65535),
                    "top_k": (1, 100),
                }
                validated = {}
                for key, (minimum, maximum) in bounds.items():
                    try:
                        value = int(thresholds.get(key, CONFIG["thresholds"][key]))
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"{key} must be a whole number.") from exc
                    if not minimum <= value <= maximum:
                        raise ValueError(f"{key} must be between {minimum} and {maximum}.")
                    validated[key] = value
                with CONFIG_LOCK:
                    CONFIG.update({"signature": signature, "log": log, "thresholds": validated})
                self._json(_analysis_payload())
            elif route == "/api/upload":
                name = str(data.get("name", ""))
                content = data.get("content")
                if Path(name).suffix.lower() not in (".log", ".txt") or Path(name).name != name:
                    raise ValueError("Upload a .log or .txt file with a valid file name.")
                if not isinstance(content, str):
                    raise ValueError("Upload content must be UTF-8 text.")
                encoded = content.encode("utf-8")
                if len(encoded) > MAX_UPLOAD_BYTES:
                    raise ValueError("Files must be 5 MB or smaller.")
                UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
                if (DATA_DIR / name).exists():
                    name = f"upload_{name}"
                destination = UPLOAD_DIR / name
                destination.write_bytes(encoded)
                with CONFIG_LOCK:
                    CONFIG["log"] = name
                self._json(_analysis_payload())
            elif route == "/api/match":
                text = data.get("text")
                if not isinstance(text, str) or not text:
                    raise ValueError("Enter text to scan.")
                if len(text) > 10000:
                    raise ValueError("Text must be 10,000 characters or fewer.")
                with CONFIG_LOCK:
                    signature = CONFIG["signature"]
                engine = CIntrusionEngine()
                try:
                    result = engine.load_signatures(str(_file_path(signature, (".txt",))))
                    if result <= 0:
                        raise RuntimeError(f"Could not load signatures (code={result}).")
                    matches = engine.match_text(text)
                finally:
                    engine.close()
                self._json({"matches": matches})
            else:
                self._json({"error": "API route not found."}, 404)
        except (ValueError, json.JSONDecodeError) as exc:
            self._json({"error": str(exc)}, 400)
        except Exception as exc:
            self._json({"error": str(exc)}, 500)

    def _static_file(self, route: str) -> None:
        if not DIST_DIR.exists():
            self._json({"error": "Frontend is not built. Run npm install and npm run build."}, 503)
            return
        relative = route.lstrip("/") or "index.html"
        requested = (DIST_DIR / relative).resolve()
        if DIST_DIR.resolve() not in requested.parents and requested != DIST_DIR.resolve():
            self._json({"error": "Not found."}, 404)
            return
        if not requested.is_file():
            requested = DIST_DIR / "index.html"
        if not requested.is_file():
            self._json({"error": "Frontend entry point is missing."}, 404)
            return
        body = requested.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(str(requested))[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    port = int(os.environ.get("INTRUSION_PORT", "8000"))
    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    print(f"Intrusion Matcher API listening at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
