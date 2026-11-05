# Cloud Sentinel

Cloud Sentinel is an autonomous log triage and security SRE assistant.
It reads host authentication logs and web access logs.
It sanitizes the log window on the host.
It sends the sanitized window and host telemetry to a remote LLM.
It stores a structured threat evaluation and shows it in a web dashboard.

The host agent is read-only. It has no shell execution path.
Model output cannot run commands on the host.

## Status

| Part | Status |
| :--- | :--- |
| TypeScript backend | Implemented |
| Static web dashboard | Implemented |
| Local mock LLM mode | Implemented |
| Kaggle T4 vLLM node | Implemented as a notebook |
| Docker and Compose | Not implemented |
| OCI production deployment | Not implemented |
| Legacy Colab setup | Placeholder only |

## Architecture

```text
AUTH_LOG + ACCESS_LOG
        |
        v
16 KB tail reader
        |
        v
Regex sanitizer
        |
        v
SHA-256 window hash
        |
        v
Single-flight triage service
        |
        v
OpenAI-compatible HTTPS request
        |
        v
Kaggle T4 vLLM node
        |
        v
Zod-validated JSON
        |
        +--> SQLite WAL store
        +--> SSE stream
        +--> Web dashboard
        +--> Discord or Slack webhook
```

The backend serves the API, the SSE stream, and the static dashboard.
The dashboard has no separate process.

## Repository Layout

```text
assignment/
├── README.md
├── specification.md              Original English specification
├── specification-vn.md           Vietnamese specification
├── BACKEND_SPEC.md               Backend design document
├── asd_ste100_basic_rules.md     Writing rules
├── cloud-sentinel-backend/       Node.js backend and dashboard
│   ├── src/                      TypeScript source
│   ├── public/                   Static dashboard
│   ├── test/                     Vitest tests
│   ├── scripts/                  Mock LLM and log seed scripts
│   ├── mock_logs/                Local test logs
│   ├── .env.example              Configuration template
│   └── .env.local                Local configuration, ignored by Git
├── kaggle-llm-node/              Kaggle inference node
│   ├── cloud_sentinel_kaggle.ipynb
│   └── vllm.log                  Last downloaded vLLM log
└── colab-llm-node/               Legacy placeholder
```

## Requirements

Local backend:

- Node.js 22 or newer
- npm 10 or newer
- Windows, Linux, or macOS

Kaggle node:

- Kaggle account with GPU access
- NVIDIA T4 x2 runtime
- Internet enabled
- Hugging Face token in Kaggle Secrets
- vLLM API key in Kaggle Secrets

## Quick Start: Local Mock Mode

Use this mode to test the backend and dashboard without Kaggle.

### 1. Install

```bash
cd cloud-sentinel-backend
npm install
```

### 2. Configure

Use `cloud-sentinel-backend/.env.local`.
The current file may point to Kaggle.
For local mock mode, set these values:

```ini
NODE_ENV=development
HOST=127.0.0.1
PORT=8501
LOG_LEVEL=info

AUTH_LOG_PATH=./mock_logs/auth.log
ACCESS_LOG_PATH=./mock_logs/access.log
DB_PATH=./sentinel_local.db
SLIDING_WINDOW_LINES=25
TAIL_BYTES=16384
POLL_INTERVAL_MS=60000
RETENTION_DAYS=30

LLM_MODE=mock
LLM_BASE_URL=http://127.0.0.1:8000
LLM_MODEL=mock-sentinel
LLM_API_KEY=
LLM_TIMEOUT_MS=30000
LLM_MAX_RETRIES=1

API_AUTH_TOKEN=local-dev-token
CORS_ORIGINS=
WEBHOOK_URL=
WEBHOOK_FORMAT=discord

IMDS_ENABLED=false
OCI_INSTANCE_ID=local-laptop-sim
OCI_SHAPE=VM.Standard.A1.Flex (Sim)
OCI_AD=LOCAL-AD-1
```

`API_AUTH_TOKEN` is the dashboard login token.
The sample local file uses `local-dev-token`.
Change it for any shared environment.

Do not commit `.env.local`.

### 3. Start the mock LLM

Open terminal 1:

```bash
cd cloud-sentinel-backend
npm run mock:llm
```

The mock LLM listens on `http://127.0.0.1:8000`.

### 4. Start the backend

Open terminal 2:

```bash
cd cloud-sentinel-backend
npm run dev
```

Open:

```text
http://127.0.0.1:8501
```

Sign in with the value of `API_AUTH_TOKEN`.
The local sample value is `local-dev-token`.

### 5. Create incidents

The sample logs contain a brute-force scenario.
Click **Run analysis now**.
The mock LLM returns a structured result.

The **Incident timeline** shows the new card.
The **Forensics** table shows the indicators of compromise.
The **Inference node** card shows the mock LLM status.

### 6. Seed other scenarios

```bash
npm run seed:logs -- a
npm run seed:logs -- b
npm run seed:logs -- c
```

- Scenario A: SSH brute force
- Scenario B: Web path probing
- Scenario C: Normal traffic

`seed:logs` replaces the two log files by default.
Add `--append` to keep old lines:

```bash
npm run seed:logs -- b --append
```

### 7. Stop local services

If you used `npm run dev`, press `Ctrl+C` in that terminal.
If you used the background start scripts, use the PID files:

```powershell
cd cloud-sentinel-backend
Stop-Process -Id (Get-Content .run\backend.pid) -Force
Stop-Process -Id (Get-Content .run\mock.pid) -Force -ErrorAction SilentlyContinue
```

The frontend stops with the backend.
Close the browser tab.

## Kaggle LLM Node

The notebook is:

```text
kaggle-llm-node/cloud_sentinel_kaggle.ipynb
```

### 1. Create the Kaggle runtime

1. Open Kaggle.
2. Create a notebook.
3. Import the notebook file.
4. Select **GPU T4 x2**.
5. Enable **Internet**.

### 2. Add secrets

Add these in **Kaggle -> Add-ons -> Secrets**:

- `VLLM_API_KEY`
- `HF_TOKEN`

The notebook also creates a random API key when `VLLM_API_KEY` is absent.

### 3. Run the cells

Run the cells in order:

1. Check runtime.
2. Install vLLM and cloudflared.
3. Set model and API key.
4. Verify the model ID.
5. Start vLLM.
6. Start the tunnel.
7. Test the public endpoint.
8. Run **Monitor requests and keep the session alive**.

The install cell pins:

- vLLM `0.32.0`
- TorchAudio `2.11.0+cu130`
- TorchVision `0.28.0+cu130`

This fixes the TorchAudio CUDA mismatch on Kaggle.

The vLLM start cell uses:

- `drawais/Qwen3.5-9B-AWQ-INT4`
- `float16`
- `compressed-tensors`
- `--enforce-eager`
- `--enable-log-requests`
- `start_new_session=True`

`start_new_session=True` detaches vLLM and cloudflared from the notebook process group.
Stopping the monitor cell will not kill them.

### 4. Connect the backend to Kaggle

The tunnel cell prints:

```text
TUNNEL_URL=https://name.trycloudflare.com
API_KEY=...
```

Set these in `cloud-sentinel-backend/.env.local`:

```ini
LLM_MODE=remote
LLM_MODEL=drawais/Qwen3.5-9B-AWQ-INT4
LLM_BASE_URL=https://name.trycloudflare.com
LLM_API_KEY=...
```

Keep `API_AUTH_TOKEN` unchanged.

Restart the backend after the change:

```bash
cd cloud-sentinel-backend
npm run build
npm start
```

The **Inference node** card must show `Online`.
You can also check:

```bash
curl -H "Authorization: Bearer <API_AUTH_TOKEN>" http://127.0.0.1:8501/api/llm/status
```

### 5. Monitor backend requests

Run **Monitor requests and keep the session alive**.
The cell:

- Prints `KAGGLE_NODE_ALIVE ok` every 60 seconds.
- Prints `Received request` and `Generated response` lines.
- Shows `DOWN ...` when the tunnel is unreachable.
- Runs for up to 12 hours.

Click **Run analysis now** in the local dashboard.
The Kaggle cell must show the new request.

### Model fallback

The official `Qwen/Qwen3.5-9B-Instruct-AWQ` ID does not exist.
The notebook uses a community 4-bit build.

If the Qwen3.5 model fails on the T4, use:

```text
Qwen/Qwen3-8B-AWQ
```

Set the vLLM quantization flag to:

```text
--quantization awq_marlin
```

## Backend Configuration

| Variable | Purpose | Local default |
| :--- | :--- | :--- |
| `NODE_ENV` | Runtime mode | `development` |
| `HOST` | Listen address | `127.0.0.1` |
| `PORT` | HTTP port | `8501` |
| `AUTH_LOG_PATH` | SSH authentication log | `./mock_logs/auth.log` |
| `ACCESS_LOG_PATH` | Web access log | `./mock_logs/access.log` |
| `DB_PATH` | SQLite file | `./sentinel_local.db` |
| `SLIDING_WINDOW_LINES` | Lines per log file | `25` |
| `TAIL_BYTES` | Tail read size | `16384` |
| `POLL_INTERVAL_MS` | Background poll interval | `60000` |
| `RETENTION_DAYS` | Database retention | `30` |
| `LLM_MODE` | `mock` or `remote` | `mock` |
| `LLM_BASE_URL` | OpenAI-compatible base URL | `http://127.0.0.1:8000` |
| `LLM_MODEL` | Served model name | `mock-sentinel` |
| `LLM_API_KEY` | Bearer key for the LLM node | empty |
| `LLM_TIMEOUT_MS` | LLM request timeout | `120000` |
| `LLM_MAX_RETRIES` | Retry count | `2` |
| `API_AUTH_TOKEN` | Dashboard and API token | `local-dev-token` |
| `WEBHOOK_URL` | Discord or Slack webhook | empty |
| `WEBHOOK_FORMAT` | `discord` or `slack` | `discord` |
| `IMDS_ENABLED` | Query OCI metadata | `false` on local |

Production requires `API_AUTH_TOKEN` with at least 16 characters.
Remote mode requires a valid `LLM_BASE_URL` and an `LLM_API_KEY` with at least 8 characters.

## API

All data routes use the API token.
Send the token as a bearer header or use the session cookie from `POST /api/session`.

| Method | Path | Purpose | Auth |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness | No |
| `GET` | `/readyz` | Database and config readiness | No |
| `GET` | `/api/llm/status` | LLM reachability and model status | Yes |
| `POST` | `/api/session` | Create a session cookie | No |
| `DELETE` | `/api/session` | Clear the session cookie | No |
| `GET` | `/api/dashboard` | Telemetry, incidents, forensics | Yes |
| `GET` | `/api/incidents` | Filter and search incidents | Yes |
| `POST` | `/api/triage/trigger` | Run one forced analysis | Yes |
| `GET` | `/api/stream` | SSE incident stream | Yes |

Example:

```bash
curl -s http://127.0.0.1:8501/healthz
curl -s -H "Authorization: Bearer $API_AUTH_TOKEN" http://127.0.0.1:8501/api/dashboard
```

## Dashboard

The dashboard has:

- Operator login
- CPU, RAM, uptime, and environment telemetry
- OCI shape, instance, and availability domain
- LLM node status and model
- Incident timeline with severity colors
- IoC cards
- Recommended mitigations
- Sanitized log viewer
- Searchable forensics table
- Severity filter
- Manual **Run analysis now** button
- Live SSE updates
- Automatic refresh every 30 seconds

## Database

SQLite uses WAL mode.
The database file is `sentinel_local.db`.
The `-wal` and `-shm` files are part of the database.
Do not delete them while the backend runs.

Read recent incidents:

```bash
sqlite3 -header -column sentinel_local.db \
  "SELECT id, timestamp, threat_category, severity, latency_ms, summary FROM incidents ORDER BY id DESC LIMIT 10;"
```

Read the full JSON for one incident:

```bash
sqlite3 -json sentinel_local.db "SELECT * FROM incidents WHERE id = 5;"
```

Show the schema:

```bash
sqlite3 sentinel_local.db ".schema incidents"
```

Back up the database:

```bash
sqlite3 sentinel_local.db ".backup 'sentinel_backup.db'"
```

## Tests and Checks

```bash
cd cloud-sentinel-backend
npm run typecheck
npm test
npm run build
npm run start
```

The current test suite covers:

- Config validation
- LLM JSON schema
- SQLite repository
- Tail reader
- Sanitizer
- SHA-256 window hash
- Telemetry
- HTTP client
- LLM status checker
- Triage single-flight and deduplication
- Webhook formats
- API, auth, rate limits, SSE, and static files

## Security

- The backend does not import `child_process`.
- The backend reads logs in read-only mode.
- The sanitizer removes tokens, cookies, passwords, JWTs, AWS keys, emails, and URL passwords.
- Source IP addresses stay in the data because they are IoCs.
- LLM output is validated with Zod before storage.
- SQLite stores only sanitized logs.
- `API_AUTH_TOKEN` protects the API and dashboard.
- `LLM_API_KEY` protects the Kaggle endpoint.
- Cloudflare Quick Tunnel is public. Keep the LLM API key secret.
- `.env.local` is ignored by Git. Never commit it.

## Troubleshooting

### The dashboard shows LLM Offline

Check the Kaggle node first:

```bash
curl -H "Authorization: Bearer <LLM_API_KEY>" <LLM_BASE_URL>/v1/models
```

If the response is `HTTP 530`, the tunnel is down.
Run the Kaggle tunnel cell again.
Copy the new URL to `.env.local`.
Restart the backend.

### The backend still uses the mock LLM

Open `.env.local`.
Confirm:

```ini
LLM_MODE=remote
LLM_BASE_URL=https://name.trycloudflare.com
LLM_API_KEY=...
```

Restart the backend.
The backend reads the file only at startup.

### PyTorch and TorchAudio CUDA mismatch

Use the notebook install cell.
It installs TorchAudio and TorchVision builds for CUDA 13.0.

### `unrecognized arguments: --disable-log-requests`

vLLM 0.32.0 removed this flag.
Use the current notebook start cell.
It uses `--enable-log-requests` instead.

### The dashboard returns 401

Use the value of `API_AUTH_TOKEN` from `.env.local`.
The session expires after 12 hours.

### The Kaggle session stops

Kaggle sessions have a 12-hour limit.
The Quick Tunnel URL changes after a new session.
Update `LLM_BASE_URL` and restart the backend.

## Current Limits

- Docker and OCI deployment are not done.
- Kaggle Quick Tunnel URLs are temporary.
- The Qwen3.5 9B AWQ build currently runs on the T4. Keep the fallback model for compatibility issues.
- The dashboard is a single static page. It has no build step.
- The backend runs one process. The single-flight guard does not coordinate multiple replicas.

## Documents

- [Original specification](specification.md)
- [Vietnamese specification](specification-vn.md)
- [Backend specification](BACKEND_SPEC.md)
- [Writing rules](asd_ste100_basic_rules.md)
