"""Audit log redaction tests."""

import json
import logging

from sentinelai.security.audit import audit_event


def test_audit_events_are_structured_and_redacted(caplog):
    with caplog.at_level(logging.INFO, logger="sentinelai.security.audit"):
        audit_event(
            "test.event",
            "failure",
            user_id=4,
            password="hidden-password",
            authorization="Bearer hidden-token",
            nested={"raw_log": "secret raw event"},
        )
    record = json.loads(caplog.records[-1].message)
    assert record["event"] == "test.event"
    assert record["password"] == "[REDACTED]"
    assert record["authorization"] == "[REDACTED]"
    assert record["nested"]["raw_log"] == "[REDACTED]"
    assert "hidden-password" not in caplog.text
    assert "hidden-token" not in caplog.text
