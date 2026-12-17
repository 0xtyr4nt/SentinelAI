# Architecture

This document records how SentinelAI is split. Stage 08 adds local authentication and role authorization on top of the Stage 07 server-rendered analyst alert console and the earlier ingestion, detection, and ML foundations.

## Goal

An analyst should eventually be able to load events, see which rule or model flagged them, and triage the result. The codebase should still be understandable when those pieces exist, so each piece lives in its own package.

## Dependency rule

Imports flow toward `sentinelai.domain`.

- `domain` imports only the Python standard library (and, later, small shared types). It does not import Flask, SQLAlchemy, Pandas, or scikit-learn.
- `detection` accepts domain events and returns findings. It does not write to the database or render HTML.
- `ingestion` turns bytes or lines into normalized event DTOs. Vendor APIs stay in `integrations`.
- `persistence` owns the SQLAlchemy extension and maps persistence records to SQLite. Routes and templates do not contain SQL.
- `services` are the use cases. They call domain logic, detection, and repository interfaces.
- `api` and `web` translate HTTP into service calls and service results into responses.
- `auth` owns password login, Flask-Login session integration, CSRF-protected forms, and role checks.
- `security` owns artifact authentication, login throttling, audit logging, and operator backups.
- `integrations` wrap Elasticsearch and Splunk. The rest of the application depends on a small interface, not on a vendor SDK.

A new feature should extend one package first. If a change needs three packages, the service is the place that connects them.

## Runtime view (future)

```
analyst browser
      |
      v
 web (HTML) or api (JSON)
      |
      v
 services
   |        |         |
   v        v         v
domain  detection  persistence
   ^
   |
ingestion --> integrations
```

Stage 07 adds the analyst web blueprint and templates. `sentinelai.web.create_app` builds a Flask application, configures the database URL, initializes SQLAlchemy, and registers health, ingestion, detection, alert, ML, and web routes. The factory creates the instance directory but does not create database tables. The dependency rule is unchanged: `domain` still does not import Flask or SQLAlchemy.

## Analyst alert console

```text
Browser -> web alert blueprint -> AlertQueryService -> Alert model -> SQLite
```

The web blueprint exposes only `GET /alerts` and `GET /alerts/<id>`. The
`AlertQueryService` owns bounded, read-only pagination and detail queries so
templates do not contain SQL or persistence logic. Jinja templates render a
responsive queue, an empty state, and a detail page using existing Alert
metadata. Raw log content is deliberately omitted from the detail view; event
IDs remain available as evidence links for future workflows.

The interface uses local CSS in `sentinelai/web/static/css/soc.css` with no
external CDN or paid service. Stage 08 requires an authenticated analyst or
administrator for the console. The routes remain read-only, pagination is
bounded, request values are validated, and Jinja autoescaping protects alert
text from HTML injection.

## Authentication and authorization

```text
browser -> auth blueprint -> Flask-Login session -> active User -> role decorator -> route
                                      |
                                      v
                              SQLAlchemy users table
```

The `User` model stores only a Werkzeug scrypt password hash. It also stores
the role (`analyst` or `admin`), active status, last login time, and basic
failed-login lockout state. There is no public registration flow and no
hardcoded administrator credential. The `create-admin` Flask CLI command
prompts for the password without placing it in process arguments.

Flask-Login supplies the signed session identity. The application configures
HTTP-only, SameSite=Lax cookies, a bounded lifetime, and strong session
protection. `SENTINELAI_SECRET_KEY` must be a private random value outside
tests. Flask-WTF protects the login form against CSRF. Browser authentication
failures redirect to `/login`; API failures return JSON `401` or `403`
responses.

Analysts can view alerts and use read-only operations. Administrators can run
sample ingestion and rule-based detection. ML training deliberately retains
its independent `X-SentinelAI-ML-Token` check; the user session does not expose
or replace that token. The health endpoint remains public for process checks.

The login limiter locks an active account after five failed attempts for five
minutes. This is intentionally a small local protection and should be
complemented by deployment-level rate limiting for internet-facing systems.

## External integrations

```text
admin request -> integrations API -> export service -> provider adapter -> external platform
                                      |
                                      v
                              local records remain unchanged
```

Stage 10 implements the provider-neutral `IntegrationAdapter` contract and an
Elasticsearch Bulk API adapter. Stage 11 adds a Splunk HTTP Event Collector
adapter through the same contract. Both adapters use the Python standard
library, so no new runtime dependency is required.

Integrations are disabled by default. The application never connects to an
external provider during startup or normal ingestion/detection. Provider
configuration comes from process environment variables, not request input.
The export API accepts only `alerts` or `events` and a bounded list of local
numeric IDs. It is administrator-only and remains subject to the existing
session, role, and CSRF controls.

Export serialization omits raw log content, credentials, passwords, tokens,
and session data. URLs are validated as absolute HTTP(S) URLs without embedded
credentials or query strings. Requests use bounded timeouts and batches.
Elasticsearch API keys are sent only in an authorization header and are never
included in payloads, responses, or error messages. Splunk HEC tokens are sent
only in the `Authorization: Splunk ...` header and are likewise excluded from
payloads, status responses, and safe error messages. Splunk configuration is
selected only from process environment variables (`SENTINELAI_SPLUNK_HEC_URL`,
`SENTINELAI_SPLUNK_HEC_TOKEN`, and optional event metadata); request bodies
cannot select a provider or endpoint. The HEC adapter sends bounded
newline-delimited JSON event batches to the configured collector endpoint and
accepts only successful HEC responses.

External failures are reported without committing, deleting, or modifying local
`SecurityEvent` or `Alert` records. No automatic export, host blocking,
firewall change, or incident response action is introduced.

## Detection architecture

```text
stored SecurityEvent records
            |
            v
   DetectionEngine -> independent rules -> DetectionFinding
            |                              |
            v                              v
       deduplication -> ThreatScorer -> Alert
```

`DetectionEngine` queries stored events and delegates evaluation to the
independently testable rules in `sentinelai.detection.rules`. Rules do not read
files or write to the database. A finding contains the rule ID, category,
explanation, risk score, severity, source/user context, detection time, and
related event IDs. The engine converts findings to `Alert` records in one
transaction and uses a deterministic rule/source/user/event-ID key for
duplicate prevention.

### Rules and limitations

- `brute_force_login`: five failed authentications from one source IP within
  five minutes.
- `multiple_failed_logins`: three failed authentications for one username and
  source IP within five minutes.
- `suspicious_ip_activity`: three `suspicious_activity` events from one source
  IP within ten minutes.
- `unusual_login_sequence`: a failed authentication followed by a successful
  authentication for the same source/user within five minutes.
- `port_scan_indicator`: five distinct port numbers in network connection
  descriptions from one source within five minutes.

Missing source IPs/usernames prevent rules that require them from firing.
Port-scan detection is not claimed unless port information is present. The
rules make no geographic, reputation, probability, or machine-learning claims.

### Scoring

`ThreatScorer` produces a bounded deterministic score. Each rule supplies an
explicit base score; additional evidence adds five points per additional item,
and the result is capped at 100. Bands are `LOW` 0-24, `MEDIUM` 25-49,
`HIGH` 50-74, and `CRITICAL` 75-100. These are explainable risk indicators,
not probabilities.

The detection API is `POST /api/v1/detection/run`; it accepts only an optional
JSON object and always analyzes stored database events. Alert retrieval is
available through `GET /api/v1/alerts` with bounded `page`/`per_page` values
and `GET /api/v1/alerts/<id>`. No endpoint executes SQL, reads arbitrary files,
creates incidents, blocks IPs, or starts active scans.

## Statistical detection

```text
stored SecurityEvents -> validation -> bounded feature extraction
                                      |
                                      v
                           IsolationForest artifact
                                      |
                                      v
                         statistical DetectionFinding -> Alert
```

Stage 09 adds `sentinelai.detection.statistical.StatisticalDetector`. It uses
structured event type, severity, metadata-presence, bounded description length,
and source activity-count features. Raw IP addresses and usernames are not
used as model identifiers. The detector requires a configurable minimum number
of valid baseline events and safely returns `insufficient_data` for smaller or
malformed input.

Training is explicit and administrator-only through
`POST /api/v1/detection/statistical/train`. Normal detection loads the local
artifact and returns `unavailable` without generating statistical alerts when
the artifact is absent or invalid. IsolationForest contamination, anomaly
threshold, minimum baseline size, and random seed are configurable. The model
artifact is restricted to the approved filename/directory, rejects symlinks,
and is verified against a SHA-256 sidecar before Joblib loading.

Statistical findings include the decision score, configured threshold, and a
plain-language explanation. Their deterministic event-based deduplication key
uses the existing Alert uniqueness protection, so repeated detection runs do
not create duplicate alerts. Scores are bounded risk indicators, not
probabilities. Statistical detection does not block hosts, modify firewalls,
create incidents automatically, or perform active scanning.

## Ingestion flow

```text
collector -> RawLogEntry -> SecurityLogParser -> NormalizedEvent
                                                   |
                                                   v
                                        IngestionService -> SecurityEvent
```

Collectors have no database responsibility. The parser accepts supported
syslog-like or Windows records, preserves original raw content, extracts
available fields, and returns `None` for malformed or timestamp-less records.
The service validates the normalized shape through the existing model, commits
items independently, reports database errors, and suppresses duplicates using
event type, source IP, timestamp, and raw content.

### Supported sources

`WindowsEventLogCollector` uses pywin32 when available and reads the configured
Windows Event Log channel in backwards/sequential read mode. The default is
the Security channel and the default limit is 100 records. It closes the read
handle and never writes, clears, or deletes events. On non-Windows systems or
without pywin32 it returns a descriptive collection error.

`LinuxLogFileCollector` reads only paths supplied by application code, with
`/var/log/auth.log` and `/var/log/secure` as defaults. It reports missing files,
permission errors, and other OS read errors without exposing file contents in
the error message. Tests use temporary files, not host logs.

`SampleLogCollector` is restricted to the repository's simulated sample file.
The sample is not telemetry and must not be interpreted as a real incident.

### Normalized fields

The internal `NormalizedEvent` has the persistence fields needed by
`SecurityEvent`: `event_type`, `source_ip`, `destination_ip`, `username`,
`description`, `raw_log`, `severity`, and a UTC `timestamp`. Missing IPs and
usernames remain `None`; they are not fabricated. ISO timestamps are converted
to UTC. Syslog's year-less timestamp format receives the current UTC year as a
normalization convention.

### API boundary

`POST /api/v1/ingestion/sample` reads the predefined simulated file only and
accepts no path, shell command, or arbitrary collector selection. It returns a
summary of collected, parsed, inserted, duplicate, skipped, and errored
records. `GET /api/v1/ingestion/status` reports that the simulated source is
available. These endpoints do not run detection or generate alerts.

Database tables remain an explicit operational step. Run
`flask --app sentinelai.web init-db` for a new local SQLite database. This
command is intentionally separate from application startup. If persistence is
unavailable, the sample endpoint returns HTTP 503 and includes the database
failure in both `errors` and `skipped_reasons`.

## Data the later stages will introduce

The following persistence tables are implemented:

| Concept | Meaning |
| --- | --- |
| Event | One normalized observation: time, source, host, and a small set of fields |
| Finding | The output of a rule or model, including a short human-readable reason |
| Alert | A finding accepted into the analyst queue |
| Incident | A group of related alerts |

`SecurityEvent` stores normalized observations, `Alert` stores detection results
for triage, and `Incident` stores investigation cases. They use integer primary
keys, indexed workflow and lookup fields, UTC timestamp defaults, non-null
requirements for core fields, and checks for supported severity/status values.
Relationships are intentionally not added yet because no foreign-key relation
between these records has been established.

SQLite is the local database because it needs no separate server on Windows.
The default URL points to `instance/sentinelai.db`. The
`SENTINELAI_DATABASE_URL` environment variable can provide another
SQLAlchemy-compatible URL, including PostgreSQL later, without changing
business logic. The application does not automatically call `create_all()` on
startup.

## Detection order

1. Deterministic rules that name the field and the condition they used.
2. Statistical models only after events are stored and a rule-based path is tested.

A model must not be the first detection, because a failed model would leave the project with no explainable result. Pandas, NumPy, and scikit-learn stay out of `requirements.txt` until that later stage.

## Machine-learning architecture

```text
simulated labeled CSV -> validation -> stratified split
                                  |
                                  v
                    shared feature extraction
                                  |
                                  v
             TF-IDF + categorical encoding + numeric imputation
                                  |
                                  v
                 LogisticRegression classifier -> Joblib artifact
                                                       |
                                                       v
                                      PredictionService -> ML API
```

The dataset is separate from production event storage. Validation requires
unique event IDs, supported labels, and no duplicate feature records.
`split_dataset` uses random seed 42 and stratification, then verifies that
train/test event IDs are disjoint. No unlabeled event is used for training.

`FeatureExtractor` is shared by training and inference. It uses text,
categorical, and numeric fields without feeding raw IP strings to the model.
`ModelTrainer` persists the preprocessing/classifier pipeline and evaluation
metrics with Joblib. `PredictionService` loads an existing artifact and never
trains during normal prediction or application startup.

`POST /api/v1/ml/train` requires an authenticated administrator session and an
explicit local admin token. Model artifacts are HMAC-authenticated with a
separate signing key before Joblib loading; unsigned and tampered artifacts are
rejected.
`POST /api/v1/ml/predict` accepts one normalized event object, and
`GET /api/v1/ml/status` reports artifact availability without exposing its full
path. Prediction confidence comes from the uncalibrated classifier output and
is explicitly not a guaranteed probability. ML predictions do not replace
rule findings, create alerts, or initiate response actions.

The dataset is small and synthetic. A strong held-out score on it is not
evidence of production detection accuracy. Real deployment would require
representative labeled telemetry, temporal validation, calibration, drift
monitoring, and security review. No external threat intelligence or cloud AI
service is used.

## Configuration

`.env.example` lists placeholders. Database configuration reads
`SENTINELAI_DATABASE_URL` from the process environment and otherwise uses the
local SQLite default. The current stage does not require `python-dotenv` or
automatically load `.env`; PowerShell, VS Code, or a future configuration
layer can provide environment variables. Secrets stay in `.env`, which is
git-ignored.

## Tests

`tests/test_project_layout.py` checks that the scaffold files exist, that the
package imports, and that `requirements.txt` stays limited to the current
stage. `tests/test_health.py` calls the Flask test client against
`create_app(testing=True)`. `tests/test_database.py` overrides the database URL
with `sqlite:///:memory:`, creates tables explicitly, tests each model, and
drops the isolated schema during teardown. It never touches the development
database. `tests/test_ingestion.py` tests mocked Windows records, temporary
Linux files, the simulated sample, malformed records, timestamp and IP
normalization, batch insertion, duplicate suppression, API validation, and the
status endpoint. No test depends on host Windows Event Logs or Linux logs.
`tests/test_detection.py` tests rule findings, scoring, deduplication,
persistence failures, and alert APIs. `tests/test_ml.py` tests dataset
validation, leakage checks, feature extraction, training, persistence,
prediction, missing models, authorization, and ML APIs. No test depends on
external datasets or services. `tests/test_web_alerts.py` tests the rendered
alert queue, responsive-page content, pagination, empty state, detail view,
missing records, and escaped alert content.
