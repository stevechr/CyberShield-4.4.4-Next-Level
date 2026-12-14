"""External attack-surface discovery tests, fully offline."""
from app.surface import (
    certificate_subdomains,
    discover_subdomains,
    discover_surface,
    enumerate_dns,
    lookup_asn,
)
from app.wordlists import load_subdomain_labels


class FakeRecord:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class FakeResolver:
    def __init__(self, table):
        self.table = table
        self.calls = []

    def resolve(self, name, rtype, lifetime=None):
        self.calls.append((name, rtype))
        values = self.table.get((name, rtype))
        if values is None:
            raise RuntimeError("NXDOMAIN")
        return [FakeRecord(value) for value in values]


def fake_resolve(table):
    def _resolve(host):
        return table.get(host, [])
    return _resolve


def test_enumerate_dns_returns_records_and_dmarc():
    resolver = FakeResolver({
        ("example.test", "A"): ["203.0.113.10"],
        ("example.test", "MX"): ["10 mail.example.test."],
        ("example.test", "TXT"): ['"v=spf1 -all"'],
        ("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=reject"'],
    })
    records = enumerate_dns("example.test", resolver=resolver)
    assert records["A"] == ["203.0.113.10"]
    assert records["MX"] == ["10 mail.example.test."]
    assert records["DMARC"] == ["v=DMARC1; p=reject"]
    assert records["AAAA"] == []
    assert records["NS"] == []


def test_discover_subdomains_keeps_only_live_hosts():
    table = {"www.example.test": ["93.184.216.34"],
             "api.example.test": ["93.184.216.35", "2001:db8::1"]}
    rows = discover_subdomains("example.test", wordlist=["www", "api", "missing"],
                               max_candidates=10, workers=3, resolve=fake_resolve(table))
    assert [row["host"] for row in rows] == ["www.example.test", "api.example.test"]
    assert rows[0]["public"] is True
    assert rows[1]["public"] is False  # 2001:db8::/32 is documentation-only
    assert rows[1]["addresses"] == ["93.184.216.35", "2001:db8::1"]


def test_discover_subdomains_respects_candidate_limit():
    calls = []

    def counting_resolve(host):
        calls.append(host)
        return []

    discover_subdomains("example.test", wordlist=["a", "b", "c", "d"],
                         max_candidates=2, resolve=counting_resolve)
    assert calls == ["a.example.test", "b.example.test"]


def test_lookup_asn_parses_team_cymru_answer():
    resolver = FakeResolver({
        ("10.113.0.203.origin.asn.cymru.com", "TXT"):
            ['"15169 | 203.0.113.0/24 | US | arin | 2000-03-30"'],
        ("AS15169.asn.cymru.com", "TXT"):
            ['"15169 | US | arin | 2000-03-30 | EXAMPLE-NET"'],
    })
    row = lookup_asn("203.0.113.10", resolver=resolver)
    assert row["asn"] == "15169"
    assert row["prefix"] == "203.0.113.0/24"
    assert row["country"] == "US"
    assert row["name"] == "EXAMPLE-NET"


def test_lookup_asn_returns_none_without_answer():
    assert lookup_asn("203.0.113.10", resolver=FakeResolver({})) is None


def test_discover_surface_aggregates_inventory():
    resolver = FakeResolver({
        ("example.test", "A"): ["203.0.113.10"],
        ("example.test", "NS"): ["ns1.example.test."],
        ("10.113.0.203.origin.asn.cymru.com", "TXT"):
            ['"64500 | 203.0.113.0/24 | PL | ripencc | 2010-01-01"'],
    })
    table = {"www.example.test": ["203.0.113.10"]}
    surface = discover_surface("example.test", resolver=resolver,
                               resolve=fake_resolve(table),
                               subdomain_wordlist=["www", "missing"],
                               max_subdomains=5, workers=2)
    assert surface["domain"] == "example.test"
    assert surface["addresses"] == ["203.0.113.10"]
    assert surface["dns"]["NS"] == ["ns1.example.test."]
    assert surface["asn"][0]["asn"] == "64500"
    assert [row["host"] for row in surface["subdomains"]] == ["www.example.test"]
    assert surface["ct_checked"] is False


def test_certificate_subdomains_parses_and_dedupes():
    payload = ('[{"name_value": "www.example.test\\n*.example.test"},'
               '{"name_value": "api.example.test"},'
               '{"name_value": "other.example.org"}]')

    def http_get(_url):
        return payload

    names = certificate_subdomains("example.test", http_get=http_get)
    assert names == ["www.example.test", "api.example.test"]


def test_certificate_subdomains_survives_a_failed_lookup():
    def http_get(_url):
        raise OSError("offline")

    assert certificate_subdomains("example.test", http_get=http_get) == []


def test_subdomain_wordlist_loads_labels():
    labels = load_subdomain_labels()
    assert "www" in labels
    assert "api-dev" in labels
    assert all(not label.startswith("/") for label in labels)
