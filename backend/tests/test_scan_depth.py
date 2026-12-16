from app import scan_depth


def test_standard_profile_keeps_the_original_limits():
    profile = scan_depth.profile(False)
    assert profile["mode"] == "standard"
    assert len(profile["tcp_ports"]) == 18
    assert profile["active_requests"] == 60
    assert profile["active_pages"] == 4
    assert profile["subdomains"] == 30
    assert profile["vuln_products"] == 1
    assert profile["include_ct"] is False
    assert profile["extra_sensitive_paths"] is False


def test_thorough_profile_widens_every_limit():
    standard = scan_depth.profile(False)
    thorough = scan_depth.profile(True, serverless=False)
    assert thorough["mode"] == "thorough"
    assert len(thorough["tcp_ports"]) > len(standard["tcp_ports"])
    assert thorough["active_requests"] > standard["active_requests"]
    assert thorough["active_pages"] > standard["active_pages"]
    assert thorough["active_params"] > standard["active_params"]
    assert thorough["active_templates"] > standard["active_templates"]
    assert thorough["active_discovery_paths"] > standard["active_discovery_paths"]
    assert thorough["subdomains"] > standard["subdomains"]
    assert thorough["passive_limit"] > standard["passive_limit"]
    assert thorough["takeover_checks"] > standard["takeover_checks"]
    assert thorough["axfr_nameservers"] > standard["axfr_nameservers"]
    assert thorough["vuln_products"] > standard["vuln_products"]
    assert thorough["vuln_min_cvss"] < standard["vuln_min_cvss"]
    assert thorough["include_ct"] is True
    assert thorough["extra_sensitive_paths"] is True
    assert thorough["port_workers"] > standard["port_workers"]


def test_thorough_port_list_is_unique_and_labelled():
    ports = scan_depth.profile(True, serverless=False)["tcp_ports"]
    numbers = [port for port, _ in ports]
    assert len(numbers) == len(set(numbers))
    assert all(0 < port < 65536 for port in numbers)
    assert all(service for _, service in ports)


def test_serverless_thorough_stays_below_the_desktop_ceiling():
    web = scan_depth.profile(True, serverless=True)
    desktop = scan_depth.profile(True, serverless=False)
    assert web["mode"] == desktop["mode"] == "thorough"
    assert web["active_requests"] < desktop["active_requests"]
    assert web["subdomains"] < desktop["subdomains"]
    assert web["passive_limit"] < desktop["passive_limit"]
    # Both run the full port inventory: it is cheap and parallel.
    assert len(web["tcp_ports"]) == len(desktop["tcp_ports"])
