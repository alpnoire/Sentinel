import json

from sensor.transport import EventTransport


def test_send_spools_when_api_is_unavailable(tmp_path, monkeypatch):
    transport = EventTransport("http://127.0.0.1:8000", "test-key", tmp_path / "queue.jsonl")
    monkeypatch.setattr(transport, "_post", lambda event: "retry")
    event = {"event_type": "network_connection"}
    assert transport.send(event) == "retry"
    assert json.loads((tmp_path / "queue.jsonl").read_text().strip()) == event


def test_send_reports_success_only_for_accepted_events(tmp_path, monkeypatch):
    transport = EventTransport("http://127.0.0.1:8000", "test-key", tmp_path / "queue.jsonl")
    monkeypatch.setattr(transport, "_post", lambda event: "rejected")
    assert transport.send({"event_type": "network_connection"}) == "rejected"
    assert not (tmp_path / "queue.jsonl").exists()


def test_flush_removes_successfully_delivered_events(tmp_path, monkeypatch):
    spool = tmp_path / "queue.jsonl"
    spool.write_text('{"event_type":"network_connection"}\n', encoding="utf-8")
    transport = EventTransport("http://127.0.0.1:8000", "test-key", spool)
    monkeypatch.setattr(transport, "_post", lambda event: "sent")
    assert transport.flush() == 1
    assert not spool.exists()


def test_flush_preserves_retryable_events(tmp_path, monkeypatch):
    spool = tmp_path / "queue.jsonl"
    event = {"event_type": "network_connection"}
    spool.write_text(json.dumps(event) + "\n", encoding="utf-8")
    transport = EventTransport("http://127.0.0.1:8000", "test-key", spool)
    monkeypatch.setattr(transport, "_post", lambda payload: "retry")
    assert transport.flush() == 0
    assert json.loads(spool.read_text().strip()) == event
