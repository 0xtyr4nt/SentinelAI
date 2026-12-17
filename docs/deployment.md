# SentinelAI Deployment and Rollback

## Production secrets

Set a randomly generated `SENTINELAI_SECRET_KEY` and a different,
randomly generated `SENTINELAI_MODEL_SIGNING_KEY`. Production startup rejects
missing, weak, placeholder, or reused values. Keep signing keys outside the
repository and protect model directories from application-untrusted writers.

Model signing key rotation requires deploying the new key alongside the old
verification key, retraining or re-signing every artifact, verifying the new
key ID, then removing the old key.

## Database preparation

Create a backup before schema initialization or upgrades:

```powershell
& '.\.venv\Scripts\python.exe' -m flask --app sentinelai.web backup-db --output instance\backup-before-upgrade.db
& '.\.venv\Scripts\python.exe' -m flask --app sentinelai.web init-db
```

The initialization operation is additive and does not delete users, events,
alerts, or incidents. Verify record counts after the operation. Restore by
stopping the application, preserving the failed database, and replacing it
with a verified backup only after confirming the backup can be opened.

## HTTP deployment

Do not use Flask's development server for internet-facing deployment. Run
behind a production WSGI server and an HTTPS reverse proxy. Forwarded client
headers must be configured only for known trusted proxies; SentinelAI does not
trust arbitrary `X-Forwarded-For` values.

Use secure cookies when HTTPS is enabled, restrict inbound access to the
required application port, and limit outbound Elasticsearch/Splunk traffic to
approved destinations.

## Rollback

Disable integrations and model-dependent operations first if a release fails.
Keep the pre-migration database backup and previous signing keys during the
rollback window. Never roll back to code that loads unsigned model artifacts;
an unavailable model is safer than weakening artifact verification.
