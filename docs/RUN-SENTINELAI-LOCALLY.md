# SENTINELAI — LOCAL MACOS OPERATIONAL RUNBOOK
## Step-by-Step Guide: Setup, Launch, Incident Workflow & Restart Verification

This document is a comprehensive, copy-paste-ready runbook for running SentinelAI locally on macOS. It is written directly for operators running the system from the command line and browser.

---

## 1. Prerequisites & Verified Toolchains

Before starting, verify that the following tools are installed on your Mac:

| Component | Minimum Version | Verified Tested Version | Verification Command |
| :--- | :--- | :--- | :--- |
| **macOS** | Sonoma 14+ / Sequoia 15+ | macOS Sonoma / Sequoia (Apple Silicon & Intel) | `sw_vers` |
| **Python** | 3.11+ | Python 3.13.5 | `python3 --version` |
| **Node.js** | 18.0+ | Node.js v26.11.1 / npm 11.20.0 | `node --version && npm --version` |
| **Ollama** | 0.3.0+ | Ollama 0.3+ / 0.4+ | `ollama --version` |
| **SQLite** | 3.35+ (with WAL & JSON support) | SQLite 3.43+ (built into macOS Python) | `sqlite3 --version` |

> [!NOTE]
> SentinelAI runs **natively on macOS** without requiring Docker. All state persistence uses durable SQLite in Write-Ahead Logging (WAL) mode.

---

## 2. Ollama Setup & Model Configuration

SentinelAI uses a local, privacy-preserving Large Language Model via Ollama for multi-agent investigation and response planning.

### Step 2.1: Install Ollama (if not already installed)
If you do not have Ollama installed:
```bash
# Option A: Via Homebrew
brew install --cask ollama

# Option B: Direct download from official website
# Download and install from https://ollama.com/download/mac
```

### Step 2.2: Launch the Ollama Service
Ensure the Ollama background daemon is running:
```bash
# Verify Ollama service is reachable
curl -s http://127.0.0.1:11434/api/tags
```
If this command fails or returns a connection refused error, start the Ollama application from macOS Spotlight or run:
```bash
ollama serve
```

### Step 2.3: Pull the Required Model
SentinelAI requires `llama3.1:8b` (native tool-calling model):
```bash
ollama pull llama3.1:8b
```

Verify that the model is downloaded and ready:
```bash
ollama list
```
*Expected output includes `llama3.1:8b`.*

---

## 3. Environment & Dependency Installation

Open Terminal and navigate to the project directory:
```bash
cd /Users/taneesh/Downloads/PROJECTS/SentinelAI
```

### Step 3.1: Python Virtual Environment
Create and activate an isolated Python virtual environment:
```bash
python3 -m venv .venv
source .venv/bin/activate
```
Verify the active Python interpreter:
```bash
which python
# Output must point to .../SentinelAI/.venv/bin/python
```

### Step 3.2: Install Backend Dependencies
Upgrade `pip` and install SentinelAI with development and testing dependencies:
```bash
pip install --upgrade pip
pip install -e ".[dev]"
```

### Step 3.3: Install Frontend Dependencies & Build Production Assets
Navigate to the `frontend/` directory, install packages, and build the production bundle:
```bash
cd frontend
npm install
npm run build
cd ..
```
*Expected output: `✓ built in ~400ms`, creating production assets in `frontend/dist/`.*

---

## 4. Configuration (`.env`)

Create your local `.env` configuration from the provided template:

```bash
cp .env.example .env
```

Review or edit `.env` using your preferred text editor (e.g. `nano .env` or `cursor .env`). For local execution with SQLite persistence and local Ollama, ensure your `.env` contains:

```ini
APP_ENV=development
LOG_LEVEL=INFO

# Local Ollama LLM provider
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1:8b

# Persistence & Durable Checkpointing
DATABASE_URL=sqlite:///./sentinelai.db
CHECKPOINTER_BACKEND=sqlite
AUDIT_DB_PATH=approval_consumption.db

# Authentication & Process Protection
SESSION_EXPIRE_SECONDS=3600
INITIAL_ADMIN_PASSWORD=AdminPassword12345!
SERVER_LOCK_PATH=./.server.lock
SHUTDOWN_TIMEOUT_SECONDS=15.0
```

> [!IMPORTANT]
> - `CHECKPOINTER_BACKEND=sqlite` enables durable state checkpoints in SQLite, ensuring investigations survive server crashes or restarts.
> - `INITIAL_ADMIN_PASSWORD` specifies the password for the initial `admin` account bootstrapped at first startup.
> - Never commit `.env` to version control.

---

## 5. Seed Demonstration User Accounts

SentinelAI uses Role-Based Access Control (RBAC). For testing all operational workflows, seed the standard operator accounts (`analyst` and `approver`):

Run this one-line Python command:
```bash
.venv/bin/python -c "
import sqlite3
from backend.app.auth.store import create_user, init_auth_db
from backend.app.auth.schemas import UserRole
from backend.app.audit.store import create_audit_connection
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.registry.store import init_registry_db

db = 'approval_consumption.db'
ensure_consumption_table(db)
init_auth_db(db)
conn = create_audit_connection(db)
init_registry_db(conn)

try:
    create_user(conn, 'admin', 'AdminPassword12345!', UserRole.ADMINISTRATOR)
    print('  [✓] Created: admin / AdminPassword12345! (Administrator)')
except sqlite3.IntegrityError:
    print('  [•] admin already exists')

try:
    create_user(conn, 'analyst', 'AnalystPassword12345!', UserRole.SECURITY_ANALYST)
    print('  [✓] Created: analyst / AnalystPassword12345! (Security Analyst)')
except sqlite3.IntegrityError:
    print('  [•] analyst already exists')

try:
    create_user(conn, 'approver', 'ApproverPassword12345!', UserRole.SECURITY_APPROVER)
    print('  [✓] Created: approver / ApproverPassword12345! (Security Approver)')
except sqlite3.IntegrityError:
    print('  [•] approver already exists')

conn.close()
print('Account setup complete.')
"
```

---

## 6. Starting SentinelAI

SentinelAI can be operated in two modes:

### Mode A: Production Single-Server Mode (Recommended)
FastAPI directly serves the backend APIs, Swagger docs, and the built React SOC console on a single port (`8000`):

```bash
source .venv/bin/activate
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Mode B: Developer Mode (With Vite Hot-Reloading)
If you wish to edit frontend source code with instant browser hot-reloading:

- **Terminal 1 (Backend)**:
  ```bash
  source .venv/bin/activate
  uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
  ```
- **Terminal 2 (Frontend Dev Server)**:
  ```bash
  cd frontend
  npm run dev
  ```
  *(Access the development UI at `http://127.0.0.1:5173`)*

---

## 7. Accessing the System & Logging In

Once the server is running, open your web browser (Chrome, Safari, Firefox, or Brave):

| Interface | URL | Description |
| :--- | :--- | :--- |
| **SOC Dashboard Console** | **[http://127.0.0.1:8000/ui](http://127.0.0.1:8000/ui)** | Full cybersecurity dashboard |
| **Swagger Interactive Docs**| **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** | Direct API exploration & execution |
| **Health Check** | **[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)** | Server liveness check (`{"status":"ok"}`); retains `"phase": "11"` as a legacy compatibility field while live subsystem status is exposed separately under `"subsystems"` |
| **Readiness Probe** | **[http://127.0.0.1:8000/ready](http://127.0.0.1:8000/ready)** | Admission, database, and degraded-LLM readiness status |

### Logging In:
1. Navigate to **`http://127.0.0.1:8000/ui`**.
2. You will be greeted with the SentinelAI SecOps authentication screen.
3. Click on the demo shortcut buttons (**`admin`**, **`analyst`**, or **`approver`**) or enter credentials manually:
   - **Administrator**: `admin` / `AdminPassword12345!`
   - **Security Analyst**: `analyst` / `AnalystPassword12345!`
   - **Security Approver**: `approver` / `ApproverPassword12345!`
4. Click **"Authenticate to SecOps Console"**.

---

## 8. Hands-On Operational Walkthrough

### Step 8.1: Trigger a Sample Security Investigation

1. Log in as **`analyst`**.
2. Open the **Command Palette** by pressing `Cmd + K` (or click **"Trigger Incident"** in the top right).
3. Select **"Trigger New Security Incident"**.
4. In the Trigger Modal:
   - **Incident Event Type**: `phishing`
   - **Incident Payload**:
     ```json
     {
       "source": "soc_firewall_sensor",
       "url": "https://secure-login-portal-phish.invalid/auth",
       "sender": "attacker@suspicious-external.invalid",
       "target": "cfo@company.local"
     }
     ```
5. Click **"Initiate Investigation"**.
6. The system executes autonomous triage, specialist analysis, and policy validation, halting safely at the **Human Approval Gate**.
7. Navigate to the **Pipeline** view: you will observe the incident with badge **"Pending Human Approval"** and next step `approval_gate`.

Alternatively, trigger via cURL in Terminal:
```bash
# 1. Authenticate as analyst
ANALYST_TOKEN=$(curl -s -X POST http://127.0.0.1:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "analyst", "password": "AnalystPassword12345!"}' | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

# 2. Trigger investigation
curl -s -X POST http://127.0.0.1:8000/investigations \
  -H "Authorization: Bearer $ANALYST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "event_type": "phishing",
    "investigation_id": "inv-macos-demo-001",
    "raw_payload": {
      "source": "soc_firewall_sensor",
      "url": "https://secure-login-portal-phish.invalid/auth",
      "target": "cfo@company.local"
    }
  }'
```

---

### Step 8.2: Review & Exercise the Approval Queue

Consequential response actions (such as firewall isolation or account quarantine) require human approval.

1. Sign out and log in as **`approver`** (`approver` / `ApproverPassword12345!`).
2. Notice the yellow counter badge on the **Approvals** navigation tab.
3. Click **Approvals**:
   - The pending review packet is displayed.
   - Inspect the incident ID, plan ID, content hash, and proposed actions table.
4. Click **"Review & Decide"**:
   - The **Human Approval Gate** modal opens.
   - Choose **"Approve Plan"** (or **"Reject Plan"**).
   - Enter your audit justification comment (e.g. `Approved for autonomous containment`).
   - Click **"Confirm Approval"**.
5. The button transitions to *Recording Decision...*, the approval is atomically consumed in SQLite, and the worker thread executes the authorized response plan.
6. The investigation status updates to **"Completed"** with verified actions.

---

### Step 8.3: Inspect Execution Results & Audit Trail

1. Click on the investigation row in the **Pipeline** view to open the **Forensic Drawer**:
   - **Overview & Evidence Tab**: Inspect the risk score, severity distribution, and findings.
   - **Response Plan Tab**: View proposed actions, namespaces, targets, and policy validation verdicts.
   - **Audit Chain Tab**: View the chronological event sequence for this specific investigation.
   - **Raw State Tab**: View the full sanitized state tree safely.
2. Navigate to the **Audit Log** tab from the top navbar:
   - Click **"Verify Global Hash Chain"**.
   - The system calls `GET /audit/verify` across all SQLite audit rows.
   - The green badge **"CRYPTOGRAPHICALLY VERIFIED"** confirms the SHA-256 rolling hash chain is 100% contiguous and intact.

---

## 9. Demonstrating Application Restart & Recovery

A core strength of SentinelAI is that state persists across crashes or restarts.

### Test Restart Survival Locally:
1. Trigger an investigation (Step 8.1) so that an incident is waiting in **"Pending Human Approval"**.
2. Switch to the Terminal running `uvicorn`.
3. Press `Ctrl + C` to stop the server:
   - Observe the graceful shutdown log: active tasks drain, SQLite connections flush, and `.server.lock` is released.
4. Verify the server process has stopped:
   ```bash
   lsof -i :8000
   # Should return empty (port released)
   ```
5. Restart the server:
   ```bash
   uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
6. Return to your browser and refresh **`http://127.0.0.1:8000/ui`**.
7. Navigate to **Approvals**:
   - **The pending investigation is fully preserved!**
   - Click **"Review & Decide"** and approve it.
   - Execution resumes seamlessly from the checkpoint and completes normally.

---

## 10. Automated Demonstration Script

You can run the fully automated multi-OS process restart demonstration at any time:
```bash
source .venv/bin/activate
.venv/bin/python scripts/demonstrate_restart.py
```
This script spawns two real, distinct OS processes (`Process A` and `Process B`), pauses at the approval gate, kills Process A with `SIGTERM`, launches Process B, recovers state, submits approval, and verifies the 11-event cryptographic hash chain.

---

## 11. Storage & Persistence File Locations

All local state is stored directly in your repository folder:

| File Path | Description | Cleanable? |
| :--- | :--- | :--- |
| `approval_consumption.db` | Main SQLite database (users, investigations, approvals, audit events, checkpoints) | Delete to reset state |
| `approval_consumption.db-wal` | SQLite Write-Ahead Log | Automatically managed |
| `approval_consumption.db-shm` | SQLite shared-memory index | Automatically managed |
| `.server.lock` | Advisory file lock (`fcntl.flock`) preventing duplicate processes | Auto-released on shutdown |
| `.bootstrap_admin_secret` | Stores auto-generated password if `INITIAL_ADMIN_PASSWORD` is omitted | Auto-created in dev |
| `frontend/dist/` | Compiled production frontend bundle served at `/ui` | Rebuilt via `npm run build` |

To perform a complete factory reset:
```bash
rm -f approval_consumption.db* .server.lock .bootstrap_admin_secret
```

---

## 12. Troubleshooting Common Issues

### Issue 1: "Address already in use" (Port 8000 occupied)
```bash
# Find and terminate the process holding port 8000
lsof -ti :8000 | xargs kill -9
```

### Issue 2: "SERVER_LOCK_ACTIVE: Another instance of SentinelAI is already running"
SentinelAI prevents concurrent server processes from corrupting the database. If a prior run was forcefully killed:
```bash
# Check if a uvicorn process is still running
ps aux | grep uvicorn

# If no process is running, remove the stale lock file:
rm -f .server.lock
```

### Issue 3: Ollama Connection Refused (`http://localhost:11434`)
```bash
# Check if Ollama is running
curl -s http://127.0.0.1:11434/api/tags

# If not responding, launch Ollama:
ollama serve
```

### Issue 4: "Model 'llama3.1:8b' not found"
```bash
ollama pull llama3.1:8b
```

### Issue 5: Frontend shows 404 at `/ui`
If `/ui` returns a 404, build the production assets:
```bash
cd frontend && npm install && npm run build && cd ..
```

---

## 13. Running the Verification Test Suites

To verify the entire platform locally, run:

```bash
# 1. Full Backend Pytest Suite (743 tests)
.venv/bin/pytest -q

# 2. Restart Demonstration Integration Tests (3 tests)
.venv/bin/pytest tests/test_restart_demonstration.py -v

# 3. Frontend Vitest Component Suite (17 tests)
npm --prefix frontend test

# 4. Frontend Production Build Check
npm --prefix frontend run build
```

---

## 14. Quick-Start Commands (Subsequent Launches)

Once the initial setup is complete, starting SentinelAI takes only 2 commands:

```bash
# 1. Start Ollama (in one terminal, or via macOS app)
ollama serve

# 2. Start SentinelAI (in project root)
source .venv/bin/activate && uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000/ui`** in your browser.

---

## 15. Hands-On Verification Checklist for User

Use this checklist to track your personal verification:

- [ ] **Ollama Service Verified**: `ollama list` shows `llama3.1:8b` installed and ready.
- [ ] **Python Venv Created**: `.venv` activated with Python 3.11+.
- [ ] **Backend Installed**: `pip install -e ".[dev]"` completed without error.
- [ ] **Frontend Built**: `npm --prefix frontend run build` created `frontend/dist/`.
- [ ] **Configuration Created**: `.env` configured with `CHECKPOINTER_BACKEND=sqlite`.
- [ ] **Accounts Seeded**: `admin`, `analyst`, and `approver` accounts created.
- [ ] **Server Launched**: `uvicorn backend.app.main:app --port 8000` running.
- [ ] **Browser Access**: `http://127.0.0.1:8000/ui` loads the cybersecurity console.
- [ ] **Analyst Incident Trigger**: Created a sample phishing investigation.
- [ ] **Approval Gate Verified**: Investigation status reflects "Pending Human Approval".
- [ ] **Process Termination**: Stopped server with `Ctrl + C` while pending approval.
- [ ] **Restart Recovery**: Restarted server; confirmed pending approval is restored intact.
- [ ] **Approver Decision**: Approved investigation; verified terminal "Completed" status.
- [ ] **Cryptographic Audit Check**: Verified hash chain integrity in the Audit Explorer.
- [ ] **Automated Test Run**: Ran `.venv/bin/pytest -q` (all 743 backend tests pass).
- [ ] **Frontend Test Run**: Ran `npm --prefix frontend test` (all 17 Vitest tests pass).
