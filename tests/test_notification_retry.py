from datetime import datetime, timezone

from notifications import dispatcher


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _DB:
    def __init__(self, delivery, alert, preference):
        self.delivery = delivery
        self.values = iter([alert, preference])

    def scalars(self, _query):
        return _Rows([self.delivery])

    def scalar(self, _query):
        return next(self.values)

    def commit(self):
        pass


def _records(*, attempts=0, max_attempts=5):
    from types import SimpleNamespace
    now = datetime.now(timezone.utc)
    delivery = SimpleNamespace(
        status="queued", next_attempt_at=None, created_at=now,
        attempts=attempts, max_attempts=max_attempts, updated_at=now,
        alert_id="alert-1", workspace_id="workspace-1", channel="slack",
        last_error=None, sent_at=None,
    )
    alert = SimpleNamespace(severity="high", code="SQLI", message="Review required", status="open", occurrences=1)
    preference = SimpleNamespace(slack_enabled=True, email_enabled=False, email_recipient=None)
    return delivery, alert, preference


def test_failed_delivery_is_rescheduled_with_exponential_backoff(monkeypatch):
    delivery, alert, preference = _records()
    monkeypatch.setattr(dispatcher, "_send_slack", lambda *_: (_ for _ in ()).throw(RuntimeError("provider unavailable")))
    result = dispatcher.dispatch_pending(_DB(delivery, alert, preference))
    assert result == {"processed": 1, "sent": 0, "retried": 1, "failed": 0}
    assert delivery.status == "queued"
    assert delivery.attempts == 1
    assert delivery.next_attempt_at is not None
    assert delivery.last_error == "provider unavailable"


def test_delivery_moves_to_failed_after_maximum_attempts(monkeypatch):
    delivery, alert, preference = _records(attempts=4, max_attempts=5)
    monkeypatch.setattr(dispatcher, "_send_slack", lambda *_: (_ for _ in ()).throw(RuntimeError("provider unavailable")))
    result = dispatcher.dispatch_pending(_DB(delivery, alert, preference))
    assert result == {"processed": 1, "sent": 0, "retried": 0, "failed": 1}
    assert delivery.status == "failed"
    assert delivery.attempts == 5
    assert delivery.next_attempt_at is None


def test_successful_delivery_clears_retry_state(monkeypatch):
    delivery, alert, preference = _records(attempts=2)
    delivery.last_error = "temporary failure"
    monkeypatch.setattr(dispatcher, "_send_slack", lambda *_: None)
    result = dispatcher.dispatch_pending(_DB(delivery, alert, preference))
    assert result == {"processed": 1, "sent": 1, "retried": 0, "failed": 0}
    assert delivery.status == "sent"
    assert delivery.sent_at is not None
    assert delivery.next_attempt_at is None
    assert delivery.last_error is None
