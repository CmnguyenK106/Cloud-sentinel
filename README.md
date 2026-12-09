# Cloud Sentinel

Cloud Sentinel is a small, self-hosted security triage service. It tails SSH
authentication and web access logs, batches the interesting lines, asks an LLM
for a strict JSON verdict, validates that verdict, and shows the resulting
incidents on a light web dashboard.

It is built for one host. There is no agent to install and no shell execution:
the service only reads log files and speaks HTTP.

```
auth.log / access.log
        |
        v
read-only tailer -> sanitizer -> batcher -> window hash
        |
        v
single-flight triage -> LLM (DeepSeek or mock) -> strict JSON
        |
        v
Zod validation -> SQLite WAL -> SSE -> dashboard
                             |
                             +--> webhook alerts
```

Current test suite: 108 tests passing across 11 files.

## Features

| Area | Details |
| --- | --- |
| Log ingestion | Incremental tail with byte offsets, rotation handling, read-only access |
| Sanitizing | Redacts tokens, cookies, e-mail addresses, and secrets before any LLM call |
| Batching | Triggers on line count or elapsed time |
| Deduplication | SHA-256 window hash prevents re-analysing the same lines |
| Single-flight | One analysis at a time, with a minimum interval between calls |
| LLM | OpenAI-compatible chat endpoint, DeepSeek by default, strict JSON output |
| Validation | Zod schema on every model response, with bounded retries |
| Storage | SQLite WAL, configurable retention |
| UI | Static HTML/CSS/JS dashboard, SSE for live logs and incidents |
| Alerts | Discord or Slack webhook on HIGH and CRITICAL |
| Telemetry | Host metrics plus AWS EC2 IMDSv2 metadata |
| Auth | Operator token, HttpOnly cookie, login rate limiting |

## Repository layout

```text
Cloud-Sentinel/
  cloud-sentinel-backend/
    src/                 API, collector, triage, LLM client, storage
    public/              Static dashboard (no build step)
    scripts/             Mock LLM, log node simulator, log seeder
    test/                Vitest suite
    .env.example         Development configuration
  deploy/terraform/      AWS infrastructure (secrets and state stay local)
  kaggle-llm-node/       Optional notebook for a hosted model
  README.md
```

`deploy/aws/` (host bootstrap scripts) and Terraform variables and state are
intentionally not committed. They contain host-specific values and secrets.

## Requirements

- Node.js 22 or newer
- npm
- A DeepSeek API key, or the bundled mock LLM for offline work
- Optional: an AWS account for the Terraform deployment

## Quick start: local demo mode

The demo uses a mock LLM and a log node that writes synthetic traffic, so no API
key and no root access are needed.

### 1. Install

```bash
cd cloud-sentinel-backend
npm ci
```

### 2. Configure

```bash
cp .env.example .env.local        # Windows: copy .env.example .env.local
```

The defaults are enough for the demo:

```ini
LLM_MODE=mock
LLM_BASE_URL=http://127.0.0.1:8000
LOG_NODE_URL=http://127.0.0.1:9100
AUTH_LOG_PATH=./mock_logs/auth.log
ACCESS_LOG_PATH=./mock_logs/access.log
```

`ENV_FILE` defaults to `.env.local`, so that file is loaded automatically.

### 3. Start the mock LLM

```bash
npm run mock:llm
```

Listens on `http://127.0.0.1:8000` and returns schema-valid verdicts.

### 4. Start the log node

```bash
npm run log:node
```

Listens on `http://127.0.0.1:9100`, writes to `mock_logs/`, and exposes the
scenario, rate, pause, and resume controls used by the dashboard.

### 5. Start the backend

```bash
npm run dev
```

Open:

```text
http://127.0.0.1:8501
```

Local authentication is off when `API_AUTH_TOKEN` is empty, and the server logs
a warning about it. Set `API_AUTH_TOKEN` to a value of 16 or more characters to
require a login, then use that value as the dashboard token.

### 6. Generate and seed traffic

Use the node card in the dashboard to pick a scenario and rate, or load a static
set of lines:

```bash
npm run seed:logs
```

### 7. Stop

Press `Ctrl+C` in each terminal. The SQLite file lives at `DB_PATH`
(`./sentinel_local.db` by default) and is safe to delete.

## Using real host logs

Point the service at the real files and disable the simulator:

```ini
AUTH_LOG_PATH=/var/log/auth.log
ACCESS_LOG_PATH=/var/log/nginx/access.log
LOG_NODE_URL=
LOG_START_AT=end
```

Run the service as a user that can read those files. On Debian and Ubuntu the
`adm` group is usually enough. The service never writes to the logs.

With `LOG_NODE_URL` empty the dashboard shows `Host logs` and hides the
generator controls.

## Using DeepSeek

```ini
LLM_MODE=remote
LLM_BASE_URL=https://api.deepseek.com
LLM_CHAT_PATH=/chat/completions
LLM_MODELS_PATH=/models
LLM_MODEL=deepseek-flash
LLM_API_KEY=<your key>
LLM_RESPONSE_FORMAT=json_object
LLM_THINKING=enabled
LLM_REASONING_EFFORT=high
LLM_MAX_TOKENS=2048
```

Notes:

- DeepSeek uses `/chat/completions` and `/models`, not the `/v1/` variants.
- JSON mode requires the word "json" and an example in the prompt; the client
  adds both automatically when `LLM_RESPONSE_FORMAT=json_object`.
- Thinking mode is optional. `deepseek-flash` accepts `json_object` with
  thinking enabled, at the cost of roughly 4 to 6 seconds per analysis instead
  of about 1.3 seconds.
- Reasoning tokens count against `max_tokens`. The client raises the limit to at
  least 2048 whenever thinking is enabled.
- The model's `reasoning_content` is not stored or displayed. Only the validated
  JSON verdict is kept.
- The API key stays on the server. It is never sent to the browser.

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| `NODE_ENV` | Runtime mode | `development` |
| `HOST` | Listen address | `127.0.0.1` |
| `PORT` | HTTP port | `8501` |
| `AUTH_LOG_PATH` | SSH authentication log | `./mock_logs/auth.log` |
| `ACCESS_LOG_PATH` | Web access log | `./mock_logs/access.log` |
| `DB_PATH` | SQLite file | `./sentinel_local.db` |
| `BATCH_MAX_LINES` | Line count that triggers a batch | `40` |
| `BATCH_MAX_WAIT_MS` | Time that triggers a batch | `10000` |
| `ANALYSIS_MIN_INTERVAL_MS` | Minimum gap between LLM calls | `30000` |
| `LIVE_LOG_LINES` | Live log ring size | `300` |
| `LOG_START_AT` | Start at `end` or `beginning` of a file | `end` |
| `LOG_NODE_URL` | Log node control URL, empty on a real host | `http://127.0.0.1:9100` |
| `LLM_MODE` | `mock` or `remote` | `mock` |
| `LLM_BASE_URL` | OpenAI-compatible base URL | `http://127.0.0.1:8000` |
| `LLM_MODEL` | Model name | `mock-sentinel` |
| `LLM_RESPONSE_FORMAT` | `json_schema` or `json_object` | `json_schema` |
| `LLM_THINKING` | `default`, `enabled`, or `disabled` | `default` |
| `LLM_REASONING_EFFORT` | `default`, `low`, `high`, or `max` | `default` |
| `LLM_MAX_TOKENS` | Output token cap | `512` |
| `API_AUTH_TOKEN` | Operator token, empty disables auth | empty |
| `WEBHOOK_URL` | Discord or Slack webhook | empty |
| `CLOUD_PROVIDER` | `local`, `aws`, or `oci` | `local` |
| `IMDS_ENABLED` | Read EC2 IMDSv2 telemetry | `false` |

## API

All routes except the health checks require the session cookie or a bearer
token when authentication is enabled.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness, including database |
| `GET` | `/api` | Service metadata |
| `POST` | `/api/session` | Exchange the operator token for a cookie |
| `DELETE` | `/api/session` | Sign out |
| `GET` | `/api/dashboard` | Telemetry, incidents, and forensics |
| `GET` | `/api/incidents` | Incident list |
| `GET` | `/api/llm/status` | Model, endpoint host, thinking mode, latency |
| `GET` | `/api/logs/status` | Tailer and node status |
| `GET` | `/api/logs/recent` | Recent sanitized lines |
| `GET` | `/api/logs/stream` | Live log SSE |
| `GET` | `/api/stream` | Incident and state SSE |
| `POST` | `/api/logs/scenario` | Switch the demo scenario |
| `POST` | `/api/logs/rate` | Change the demo line rate |
| `POST` | `/api/logs/pause` | Pause the demo generator |
| `POST` | `/api/logs/resume` | Resume the demo generator |
| `POST` | `/api/triage/trigger` | Run an analysis immediately |

## Tests

```bash
cd cloud-sentinel-backend
npm run typecheck
npm test
npm run build
```

## Deployment

The reference deployment is a single EC2 instance managed by Terraform:

- One `t3.micro` instance in a public subnet, no NAT gateway.
- CloudFront terminates TLS on its default certificate, so no domain and no
  certificate renewal are required.
- Nginx listens on plain HTTP 80 as the CloudFront origin. The security group
  accepts that port only from the AWS-managed CloudFront origin-facing prefix
  list. The backend stays on `127.0.0.1:8501`.
- Secrets live in SSM Parameter Store and are fetched at boot.
- SQLite backups go to a private S3 bucket, sanitized service logs go to
  CloudWatch, and the operator token is required at the edge-facing UI.
- SSM Session Manager and port forwarding provide admin access without SSH.

Terraform lives in `deploy/terraform/`. Variables, state, and the host bootstrap
scripts are deliberately excluded from this repository.

## Security model

- The collector only reads logs. There is no `child_process`, no `eval`, and no
  remote command execution anywhere in the backend.
- Log lines are sanitized before they leave the host.
- The operator token protects the dashboard; cookies are `HttpOnly` and
  `SameSite=Strict`, and `Secure` in production.
- Login attempts are rate limited in the application and again at Nginx.
- The dashboard never receives the LLM API key.

## Limitations

- This is a single-host design with SQLite, not a clustered SIEM.
- The log node simulator is a demo tool, not a real SSH or Nginx server.
- Webhook delivery needs a confirmed endpoint; failures are logged, not retried
  indefinitely.
- The model's reasoning text is discarded; only the structured verdict is kept.
