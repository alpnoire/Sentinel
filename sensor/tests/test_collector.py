import socket
from types import SimpleNamespace

from sensor import collector


def test_collects_external_connection_and_builds_event(monkeypatch):
    fake = SimpleNamespace(
        pid=4242,
        type=socket.SOCK_STREAM,
        status="ESTABLISHED",
        laddr=SimpleNamespace(ip="192.168.1.20", port=51000),
        raddr=SimpleNamespace(ip="198.51.100.8", port=443),
    )
    monkeypatch.setattr(collector.psutil, "net_connections", lambda kind: [fake])
    monkeypatch.setattr(collector.psutil, "Process", lambda pid: SimpleNamespace(name=lambda: "browser.exe"))

    result = collector.collect_connections()
    assert len(result) == 1
    event = result[0].event
    assert event["event_type"] == "network_connection"
    assert event["source_ip"] == "192.168.1.20"
    assert event["destination_ip"] == "198.51.100.8"
    assert event["event_metadata"]["destination_port"] == 443
    assert event["event_metadata"]["process_name"] == "browser.exe"


def test_ignores_loopback_and_unconnected_sockets(monkeypatch):
    loopback = SimpleNamespace(pid=None, type=socket.SOCK_STREAM, status="LISTEN", laddr=("127.0.0.1", 8000), raddr=())
    no_remote = SimpleNamespace(pid=None, type=socket.SOCK_STREAM, status="ESTABLISHED", laddr=("192.168.1.2", 5000), raddr=())
    monkeypatch.setattr(collector.psutil, "net_connections", lambda kind: [loopback, no_remote])
    assert collector.collect_connections() == []
