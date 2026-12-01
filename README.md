# PQC-RI & CASK Architecture Platform

Modular Post-Quantum Cryptography Readiness Index (PQC-RI) & Context-Aware Synthetic Key (CASK) synthesis platform.

## Structure
- `backend/main.py` — FastAPI server implementing PQC-RI assessment, CASK 5-stage pipeline, HKDF-SHA256 key separation, and AES-256-GCM authenticated encryption.
- `frontend/index.html` & `frontend/app.js` — Interactive dashboard (CBOM registry, priority queue, CASK handshake & attack simulator, Before/After encryption comparison, architectural diff).
- `start_project.bat` / `start_project.sh` — One-click launch scripts for Windows and Linux.

The FastAPI service also serves the dashboard from the same origin. For Render, use build command `pip install -r backend/requirements.txt` and start command `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`.
