"""Asset snapshot and change-detection tests, fully offline."""
from app.asset_snapshot import build_snapshot, diff_snapshots


def test_build_snapshot_normalizes_and_sorts():
    snapshot = build_snapshot(
        addresses=["203.0.113.10", "203.0.113.10", " 2001:db8::1 "],
        mx=["10 mail.example.test."],
        ns=["ns2.example.test", "ns1.example.test"],
        subdomains=["www.example.test"],
        open_ports=[443, "80", 443, "bad", 70000],
        technologies=["nginx", "", "WordPress"],
        taken_at="2026-12-14T10:00:00+00:00",
    )
    assert snapshot["addresses"] == ["2001:db8::1", "203.0.113.10"]
    assert snapshot["ns"] == ["ns1.example.test", "ns2.example.test"]
    assert snapshot["open_ports"] == [80, 443]
    assert snapshot["technologies"] == ["WordPress", "nginx"]
    assert snapshot["taken_at"] == "2026-12-14T10:00:00+00:00"


def test_diff_reports_new_ports_subdomains_and_technologies():
    previous = build_snapshot(addresses=["203.0.113.10"], open_ports=[80],
                              subdomains=["www.example.test"], technologies=["nginx"])
    current = build_snapshot(addresses=["203.0.113.10", "203.0.113.11"],
                             open_ports=[80, 8443],
                             subdomains=["www.example.test", "dev.example.test"],
                             technologies=["nginx", "WordPress"])
    changes = {change["kind"]: change for change in diff_snapshots(previous, current)}
    assert set(changes) == {"asset_new_addresses", "asset_new_open_ports",
                            "asset_new_subdomains", "asset_new_technologies"}
    assert changes["asset_new_open_ports"]["severity"] == "high"
    assert changes["asset_new_open_ports"]["evidence"]["added"] == [8443]
    assert "dev.example.test" in changes["asset_new_subdomains"]["summary"]


def test_diff_reports_removed_address_as_info():
    previous = build_snapshot(addresses=["203.0.113.10"])
    current = build_snapshot(addresses=["203.0.113.20"])
    changes = diff_snapshots(previous, current)
    kinds = {change["kind"]: change for change in changes}
    assert kinds["asset_new_addresses"]["severity"] == "medium"
    assert kinds["asset_removed_addresses"]["severity"] == "info"


def test_diff_is_quiet_for_first_snapshot_and_unchanged_assets():
    current = build_snapshot(addresses=["203.0.113.10"], open_ports=[443])
    assert diff_snapshots(None, current) == []
    assert diff_snapshots({}, current) == []
    assert diff_snapshots(current, build_snapshot(addresses=["203.0.113.10"], open_ports=[443])) == []


def test_diff_ignores_removed_ports_to_avoid_noise():
    previous = build_snapshot(open_ports=[80, 443])
    current = build_snapshot(open_ports=[443])
    assert diff_snapshots(previous, current) == []
