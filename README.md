# SentinelAI

SentinelAI is a local-first security operations platform. The long-term goal is to help an analyst turn raw security events into explainable alerts. **Stage 08 runs a Flask process with log ingestion, deterministic rules, local ML classification, alert persistence, JSON APIs, a read-only analyst alert console, and local analyst authentication.**

## Problem statement

Security teams collect more events than a person can review. A full SIEM is often too heavy for a lab, a student project, or a small team that wants a clear Python codebase. SentinelAI is planned as a small SOC (security operations center) application: normalize events, apply detections that can be tested, and show the result to an analyst. That product does not exist yet. This repository currently records the architecture and the files needed to build it in stages.

## Objectives

- Keep detection, storage, and the web interface in separate packages so each can be tested on its own.
- Prefer explainable results over a black-box score. A future rule should say why an event was flagged.
- Add one working slice per stage, and do not describe a slice as working until tests cover it.
- Stay runnable on Windows with the standard `python` command and a virtual environment.

## Planned features

These items remain future work; Stage 07 adds a read-only alert presentation layer while preserving existing APIs and detection services.

| Area | Planned behavior |
| --- | --- |
| Ingestion | Collect supported local logs and normalize them into events |
| Detection | Five deterministic rules; statistical models are future work |
| Workflow | Alerts and incidents an analyst can triage |
| Analyst UI | Server-rendered responsive alert queue and detail pages |
| Persistence | SQLite through SQLAlchemy |
| Access | Authentication and roles |
| Integrations | Optional Elasticsearch and Splunk adapters |

## Technology stack

| Concern | Choice | Status |
| --- | --- | --- |
| Language | Python 3.11 or newer (checked here with 3.13) | In use |
| Web | Flask | Installed. Application factory, authentication, and `GET /api/v1/health` |
| Pages | HTML, CSS, JavaScript, Bootstrap | Not added |
| Charts | Chart.js | Not added |
| Database | SQLite and SQLAlchemy | Installed; three models are implemented |
| Data and models | Pandas, NumPy, scikit-learn, Joblib | Installed; local classifier implemented |
| Tests | pytest and the Flask test client | Installed from `requirements.txt` |
| Config | Flask defaults plus environment override | `SENTINELAI_DATABASE_URL` is supported |

Runtime and test dependencies are declared in `requirements.txt`; database,
machine-learning, and authentication libraries are added in the stage that
first uses them.

## Architecture

Dependencies point inward. A package may call the layer inside it. It does not import the layers outside it.

```
web / api  ->  services  ->  domain
                  |            ^
                  v            |
            persistence    detection
                  ^
            integrations / ingestion
```

| Package | Responsibility when implemented |
| --- | --- |
| `sentinelai.domain` | Events, alerts, incidents, and severity. No Flask and no SQLAlchemy. |
| `sentinelai.detection` | Explainable rules, scoring, and alert orchestration over stored events. |
| `sentinelai.ingestion` | Read-only collectors, parsers, normalized event DTOs, and batch persistence. |
| `sentinelai.services` | Use cases that coordinate domain, detection, and repositories. |
| `sentinelai.persistence` | SQLAlchemy extension and models. SQLite for local development. |
| `sentinelai.api` | Health, ingestion, detection, ML, and paginated alert JSON endpoints. |
| `sentinelai.web` | Application factory and read-only analyst alert pages. |
| `sentinelai.auth` | Password login, secure sessions, CSRF-protected forms, and role checks. |
| `sentinelai.security` | Artifact authentication, login throttling, audit logging, and backup controls. |
| `sentinelai.integrations` | Provider-neutral export interface with optional Elasticsearch and Splunk HEC adapters. |

`create_app()` lives in `sentinelai.web`, initializes the SQLAlchemy extension, and calls `register_api()` in `sentinelai.api`. Routes are not declared inside the factory. See [docs/architecture.md](docs/architecture.md).

## Database architecture

Stage 03 uses Flask-SQLAlchemy with an extension object created in
`sentinelai.persistence` and initialized by the application factory. The
default database is SQLite at `instance/sentinelai.db`; the instance directory
is created when the application is constructed. Set `SENTINELAI_DATABASE_URL`
to switch to another SQLAlchemy-supported URL, including a future PostgreSQL
deployment. No password or other secret is hardcoded.

The persistence layer currently defines `SecurityEvent`, `Alert`, and
`Incident`. Application startup does not create tables automatically; schema
creation and future migrations remain an explicit operational step. Tests use
an isolated SQLite in-memory database and never touch the development database.

## Log collection and ingestion

Stage 04 supports three read-only sources: `WindowsEventLogCollector` reads the
Windows `Security` channel through optional `pywin32`; `LinuxLogFileCollector`
reads configured authentication logs, defaulting to `/var/log/auth.log` and
`/var/log/secure`; and `SampleLogCollector` reads only the repository's clearly
labelled simulated sample file. The Windows collector is bounded, extracts
event ID, source, timestamp, message inserts, and computer metadata, and never
modifies event logs. All collectors report missing or inaccessible sources
without crashing.

The simulated sample contains successful and failed logins, repeated failed
attempts, SSH authentication failure, suspicious authentication, unusual
connection activity, and one malformed line. It is development data, not a
real security incident.

`SecurityLogParser` extracts timestamps, source/destination IP addresses,
usernames, event types, descriptions, and raw content. ISO timestamps are
converted to UTC. Syslog timestamps omit the year, so the current UTC year is
used as a format normalization convention. Entries without a usable timestamp
are skipped and reported. The ingestion service persists valid events as
`SecurityEvent` records, returns counts, and suppresses identical duplicates.

Safe API endpoints:

```text
GET  /api/v1/ingestion/status
POST /api/v1/ingestion/sample
```

The POST endpoint accepts an optional empty JSON object only; it never accepts
client filesystem paths or commands. The database schema must already be
initialized explicitly, consistent with the no-automatic-table-creation policy.
Initialize the local schema with:

```powershell
& '.\.venv\Scripts\python.exe' -m flask --app sentinelai.web init-db
```

If the schema is unavailable, the sample endpoint returns HTTP 503 with a
database failure reason rather than reporting a false successful ingestion.

## Rule-based threat detection

Detection reads only persisted `SecurityEvent` records. It does not read files,
execute log contents, create incidents, or modify source events. The following
rules are enabled:

| Rule | Evidence | Default threshold |
| --- | --- | --- |
| Brute-force login | Failed authentications grouped by source IP | 5 in 5 minutes |
| Multiple failed logins | Failed authentications grouped by source IP and username | 3 in 5 minutes |
| Suspicious IP activity | Suspicious events grouped by source IP | 3 in 10 minutes |
| Unusual login sequence | Failure followed by success for the same source/user | Within 5 minutes |
| Port scan indicator | Distinct destination ports in network connection descriptions | 5 in 5 minutes |

Rules skip events when required fields are unavailable. Port-scan detection is
only produced when connection events contain parseable port numbers.

Risk scores are deterministic heuristic values from 0 to 100. Rule base scores
are increased by a fixed evidence-count increment and mapped to severity bands:
`LOW` (0-24), `MEDIUM` (25-49), `HIGH` (50-74), and `CRITICAL` (75-100).
Scores are risk indicators, not probabilities. Each alert stores its rule ID,
category, score, severity, explanation, source IP, username when available,
detection timestamp, and related event IDs. A deterministic rule/event
deduplication key prevents repeated runs from creating duplicate alerts.

Detection APIs:

```text
POST /api/v1/detection/run
GET  /api/v1/detection/status
GET  /api/v1/alerts?page=1&per_page=20
GET  /api/v1/alerts/<alert_id>
```

The current rules are local heuristics. They do not provide geographic
analysis, threat-intelligence reputation, probability estimates, active
scanning, blocking, or incident response.

## Statistical anomaly detection

Stage 09 adds an optional, explainable IsolationForest detector. It analyzes
only stored normalized `SecurityEvent` records and complements the existing
rules; it never replaces them. Statistical training requires at least the
configured baseline size (10 valid events by default). Insufficient or
malformed data produces a safe skipped result and cannot create alerts.

The contamination value and anomaly decision threshold are configurable through
the application configuration. The model is stored at
`instance/models/statistical_detector.joblib` with a SHA-256 checksum sidecar.
The loader requires the expected filename and directory, rejects symlinks, and
verifies the checksum before loading. Protect the model directory with normal
filesystem permissions because Joblib artifacts must never be treated as
untrusted uploads.

Statistical training is administrator-only:

```text
POST /api/v1/detection/statistical/train
POST /api/v1/detection/run
```

Repeated runs use the existing deterministic Alert `dedup_key` and do not
create duplicate statistical alerts. Anomaly scores and explanations are risk
indicators, not guaranteed probabilities or production-grade accuracy claims.

## Elasticsearch integration

Stage 10 adds an optional provider-neutral export boundary and an Elasticsearch
Bulk API adapter. Integrations are disabled by default, and no external network
connection is made during application startup, ingestion, detection, or ML
prediction.

Enable the adapter only through private process environment configuration:

```powershell
$env:SENTINELAI_INTEGRATION_PROVIDER = "elasticsearch"
$env:SENTINELAI_ELASTICSEARCH_URL = "https://localhost:9200"
$env:SENTINELAI_ELASTICSEARCH_INDEX = "sentinelai-alerts"
$env:SENTINELAI_ELASTICSEARCH_API_KEY = "set-a-private-value"
```

Only administrators can view integration status or initiate an export. Export
requests accept a fixed resource type and bounded local record ID list; they do
not accept URLs, filesystem paths, SQL, or arbitrary payloads. Credentials,
passwords, session data, and raw log content are excluded from exported
payloads. External failures leave local events and alerts unchanged.

```text
GET  /api/v1/integrations/status
POST /api/v1/integrations/export
```

The adapter uses Python's standard-library HTTP client, bounded timeouts and
batches, and TLS validation by default. Stage 11 adds the optional Splunk HTTP
Event Collector adapter through the same interface; no new dependency is
required.

## Splunk HEC integration

Stage 11 adds an optional Splunk HEC export adapter. It is disabled by default
and makes no network connection unless the provider is explicitly selected:

```powershell
$env:SENTINELAI_INTEGRATION_PROVIDER = "splunk"
$env:SENTINELAI_SPLUNK_HEC_URL = "https://splunk.example:8088/services/collector/event"
$env:SENTINELAI_SPLUNK_HEC_TOKEN = "set-a-private-value"
$env:SENTINELAI_SPLUNK_INDEX = "sentinelai-alerts"
$env:SENTINELAI_SPLUNK_SOURCE = "sentinelai"
$env:SENTINELAI_SPLUNK_SOURCETYPE = "security_event"
```

Only administrators can view status or initiate exports. The endpoint and HEC
token are process configuration, never request input. URLs must be explicit
HTTP(S) URLs without embedded credentials, query strings, or fragments. Export
payloads use bounded newline-delimited HEC events built from the existing
sanitized serializers; raw logs, credentials, tokens, passwords, and session
data are excluded. External failures never modify local events or alerts.

## Analyst alert console

Stage 07 adds a responsive, dark SOC-inspired, server-rendered interface:

```text
GET /alerts
GET /alerts/<alert_id>
```

The queue provides bounded pagination, severity/status context, rule IDs,
source information, risk scores, detection timestamps, empty states, and links
to alert detail pages. The detail view shows detection context and related
event IDs but intentionally does not render raw log content. The UI is
read-only; alert mutation, authentication, and incident workflows are not part
of this stage. Jinja autoescaping remains enabled and no external UI or paid
service dependency was added.

## Machine-learning threat classification

## Authentication and authorization

Stage 08 adds local authentication through the `sentinelai.auth` package. Users
are stored in the SQLAlchemy `users` table with a Werkzeug `scrypt` password
hash, an `analyst` or `admin` role, active status, and basic failed-login
lockout fields. Passwords and hashes are never returned by an API or rendered
in a template.

Browser login uses Flask-Login sessions and Flask-WTF CSRF protection. Session
cookies are HTTP-only and SameSite=Lax, with a bounded lifetime. Set
`SENTINELAI_SECRET_KEY` to a private random value before running the server;
the development test secret is never used outside testing. Enable secure
cookies when serving through HTTPS.

There is no public registration and no default administrator password. Initialize
the database, then create an administrator with a hidden password prompt:

```powershell
& '.\\.venv\\Scripts\\python.exe' -m flask --app sentinelai.web init-db
& '.\\.venv\\Scripts\\python.exe' -m flask --app sentinelai.web create-admin
```

Analysts may view the alert console and read-only alert APIs. Administrators
may run ingestion and detection operations. ML training remains separately
protected by `X-SentinelAI-ML-Token`; it is not replaced by or combined with
normal user authentication.

The login endpoint applies a five-failure, five-minute account lockout. This is
basic local brute-force protection, not a substitute for a reverse proxy or
enterprise identity provider in a production deployment.

Stage 06 adds a local scikit-learn classification pipeline in `sentinelai.ml`.
The isolated dataset at `sentinelai/ml/data/training_events.csv` contains
clearly labelled simulated examples for normal activity, brute-force activity,
suspicious authentication, port scanning indicators, and suspicious network
activity. It is separate from production `SecurityEvent` rows and is not
claimed to represent real-world accuracy.

Features include event type, text description, severity, authentication
outcome, username presence, a private/loopback IP indicator, failed-login
count, and event frequency. Raw IP addresses are never used as identifiers.
Missing values are handled safely and the same feature schema and
preprocessing pipeline is used for training and prediction.

The baseline is reproducible logistic regression with balanced classes and
random seed 42. The trainer reports accuracy, per-class precision/recall/F1,
and a confusion matrix. The saved artifact is a Joblib file under
`instance/models/threat_classifier.joblib`, outside application source code.
It is ignored by Git and is not retrained on startup or prediction requests.

ML endpoints:

```text
GET  /api/v1/ml/status
POST /api/v1/ml/predict
POST /api/v1/ml/train
```

Training requires an authenticated administrator session and the
`X-SentinelAI-ML-Token` header matching the local `SENTINELAI_ML_ADMIN_TOKEN`
environment value or `ML_ADMIN_TOKEN` test configuration. Model artifacts are
HMAC-authenticated with a signing key separate from `SENTINELAI_SECRET_KEY`
before Joblib loading; unsigned or tampered artifacts are rejected. Prediction
returns uncalibrated classifier confidence with an explicit note that it is not
a guaranteed probability. ML predictions do not automatically create alerts or
trigger response actions; rule-based detection remains independent.

## Prerequisites

- Windows 10 or Windows 11
- Python 3.11 or newer available as `python` on `PATH`
- PowerShell

The `py` launcher is optional. This workspace uses `python` because `py` is not installed.

## Project layout

```
SentinelAI/
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
├── pytest.ini
├── requirements.txt
├── docs/
│   └── architecture.md
├── sentinelai/
│   ├── __init__.py
│   ├── api/
│   │   ├── __init__.py
│   │   └── health.py
│   ├── detection/
│   ├── domain/
│   ├── ingestion/
│   ├── integrations/
│   ├── persistence/
│   ├── services/
│   └── web/
│       ├── __init__.py
│       └── config.py
└── tests/
    ├── test_health.py
    └── test_project_layout.py
```

## Windows setup

Run these commands from PowerShell. They create a virtual environment and install the Stage 06 dependencies.

```powershell
cd D:\project\SentinelAI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
# Optional, Windows-only support for the real Windows Event Log collector:
python -m pip install pywin32
python -m pytest
```

If activation is blocked by the execution policy, allow it for the current PowerShell process only, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

You can also skip activation and call the virtual environment directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest
```

`.env.example` documents supported environment values. Do not put real secrets in it. Copy it to `.env` when local environment management is useful:

```powershell
Copy-Item .env.example .env
```

## Run the Flask backend

From `D:\project\SentinelAI`, with the virtual environment active:

```powershell
python -m flask --app sentinelai.web run --host 127.0.0.1 --port 5000
```

Without activation:

```powershell
.\.venv\Scripts\python.exe -m flask --app sentinelai.web run --host 127.0.0.1 --port 5000
```

Flask calls `create_app()` with testing mode off. This is the development server. Leave the window open while you call the API. Stop it with Ctrl+C.

## Health endpoint

No authentication header is required.

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:5000/api/v1/health -Method Get
```

`GET /api/v1/health` returns HTTP 200 and this JSON body:

```json
{
  "status": "healthy",
  "application": "SentinelAI",
  "version": "0.1.0"
}
```

An unknown path such as `/api/v1/not-a-route` returns HTTP 404.

## Automated tests

With the virtual environment active:

```powershell
python -m pytest
```

Without activation:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

`tests/test_health.py` uses Flask's test client. `tests/test_database.py` uses an in-memory SQLite database for model and isolation checks. `tests/test_ingestion.py` uses mocked Windows records, temporary files, and simulated sample data. `tests/test_web_alerts.py` verifies the analyst queue, pagination, empty state, detail page, 404 behavior, and HTML escaping. `tests/test_project_layout.py` checks the scaffold and dependency list.

## Roadmap

| Stage | Scope | Status |
| --- | --- | --- |
| 01 | Architecture, folders, README, license, ignore rules, env example, layout test | Complete |
| 02 | Flask application factory and `GET /api/v1/health`, with tests | Complete |
| 03 | Environment database configuration and SQLAlchemy schema for events, alerts, and incidents | Complete |
| 04 | Read-only log collectors, parsing, normalization, persistence, and sample API | Complete |
| 05 | Explainable rule-based threat detection, scoring, alert persistence, and APIs | Complete |
| 06 | Reproducible local ML threat classification and prediction APIs | Complete |
| 07 | Read-only responsive analyst alert queue and detail pages | Complete |
| 08 | Authentication, secure sessions, roles, and route authorization | Complete |
| 09 | Statistical detection with scikit-learn | Complete |
| 10 | Optional Elasticsearch adapter with provider-neutral interface | Complete |
| 11 | Optional Splunk HEC adapter using provider-neutral interface | Complete |
| 12 | Security hardening, artifact authentication, reliability, and deployment controls | Complete |

Each stage should land with tests and with the README updated so it matches what actually runs.

## Current non-goals

The following are intentionally absent:

- Cloud AI services and production model hosting
- Automated database migrations and application queries
- Full dashboard pages, charts, and workflows
- Advanced log formats and system-wide collectors
- Logstash and Kibana clients

Stage 12 security controls and rollback procedures are documented in
[docs/deployment.md](docs/deployment.md). Runtime installation can use the
hash-pinned `requirements.lock`; run `scripts/security_audit.ps1` with the
development `pip-audit` tool installed to verify dependency hashes and known
vulnerabilities.

## License

Released under the [MIT License](LICENSE).
