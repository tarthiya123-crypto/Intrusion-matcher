# Intrusion Matcher

A local React security operations dashboard backed by the existing native C analyzer. It includes a purple 3D-inspired interface, threat and severity charts, alert filtering, CSV export, a live signature matcher, and configurable analysis thresholds.

The Python API uses only the standard library and the existing ctypes C bridge. The frontend is React + Vite with Recharts.

## Run in development

Requirements: Python 3, Node.js, npm, and a working C bridge (`ids_bridge.dll` on Windows, or GCC to build the bridge on other platforms).

In the project directory, open two terminals:

```powershell
# Terminal 1 — local analysis API
python server.py
```

```powershell
# Terminal 2 — React development server
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://127.0.0.1:5173`). The API binds to `127.0.0.1:8000`; it is not exposed to the network.

## Production build

```powershell
npm install
npm run build
python server.py
```

Then open `http://127.0.0.1:8000`. The Python server serves the built React app and API from one local origin.

## Dashboard features

- **Overview:** analyzed log metrics, IP risk landscape, top sources ranked by the C min-heap, attack-category bars, and severity donut.
- **Alerts & forensics:** filterable alert events, per-IP behavior, raw log preview, and a downloadable C-generated CSV report.
- **Signature lab:** run text through the native Aho–Corasick matcher and inspect loaded signatures and trie telemetry.
- **Engine settings:** choose a bundled log/signature set, upload a `.log` or `.txt` file (up to 5 MB), and configure behavioral thresholds.

Uploaded files are stored under `data/uploads/`, which is excluded from Git. The dashboard analyzes local files only.

## Existing C CLI and tests

The command-line program and data-structure implementations remain available:

```bash
make
bash run_tests.sh
```

Signature file format: `id|attack name|severity 1-5|pattern` (lines starting with `#` are comments).

Log format: `YYYY-MM-DD HH:MM:SS <ip> <message>`. Failed-login markers and `dport=NUMBER` values are used by the behavioral analyzer.

See `docs/REPORT.md`, `docs/VIVA.md`, and `docs/DEMO_SCRIPT.md` for the C architecture and project notes.
