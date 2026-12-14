import socket

from app.udp_discovery import discover_udp_services, probe_payload, probe_udp


class FakeSocket:
    def __init__(self, reply=b"", error=None):
        self.reply = reply
        self.error = error
        self.sent = None
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def sendto(self, data, address):
        self.sent = (data, address)

    def recvfrom(self, _size):
        if self.error:
            raise self.error
        return self.reply, ("127.0.0.1", 53)

    def close(self):
        self.closed = True


def test_payloads_exist_for_known_services_only():
    for port in (53, 123, 161, 1900, 5353):
        assert probe_payload(port)
    assert probe_payload(9999) is None


def test_probe_udp_classifies_a_valid_reply_as_open():
    reply = probe_payload(53)  # a DNS response echoes the transaction id
    fake = FakeSocket(reply=reply)
    result = probe_udp("127.0.0.1", 53, sock_factory=lambda: fake)
    assert result["state"] == "open"
    assert result["validated"] is True
    assert fake.sent[1] == ("127.0.0.1", 53)
    assert fake.closed is True


def test_probe_udp_distinguishes_timeout_from_closed():
    timeout = probe_udp("127.0.0.1", 123, sock_factory=lambda: FakeSocket(error=socket.timeout()))
    assert timeout["state"] == "open_or_filtered"
    reset = probe_udp("127.0.0.1", 123, sock_factory=lambda: FakeSocket(error=ConnectionResetError()))
    assert reset["state"] == "closed"


def test_discover_udp_services_is_bounded(monkeypatch):
    calls = []

    def fake_probe(ip, port, timeout=0.5, sock_factory=None):
        calls.append(port)
        return {"port": port, "service": "test",
                "state": "open" if port == 53 else "open_or_filtered"}

    monkeypatch.setattr("app.udp_discovery.probe_udp", fake_probe)
    result = discover_udp_services("192.0.2.1", ports=(53,) + tuple(range(100, 120)))
    assert len(calls) == 8
    assert [row["port"] for row in result["open"]] == [53]
    assert "open or filtered" in result["note"]
