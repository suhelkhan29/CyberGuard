from backend.url_checks import (
    check_at_symbol,
    check_hyphens,
    check_plain_http,
    check_raw_ip,
    check_subdomains,
    run_structure_checks,
)


def test_raw_ip_flagged():
    assert check_raw_ip("http://192.168.0.1/login").flagged


def test_ipv6_literal_flagged():
    assert check_raw_ip("http://[2001:db8::1]/").flagged


def test_domain_name_not_flagged_as_ip():
    assert not check_raw_ip("https://google.com").flagged


def test_at_symbol_flagged():
    assert check_at_symbol("https://paypal.com@evil.com/login").flagged


def test_normal_url_has_no_at_symbol():
    assert not check_at_symbol("https://google.com/search").flagged


def test_deep_subdomains_flagged():
    assert check_subdomains("https://a.b.c.d.example.com").flagged


def test_normal_subdomain_not_flagged():
    assert not check_subdomains("https://login.google.com").flagged


def test_many_hyphens_flagged():
    assert check_hyphens("https://my-secure-bank-login.com").flagged


def test_one_hyphen_not_flagged():
    assert not check_hyphens("https://my-site.com").flagged


def test_plain_http_flagged():
    assert check_plain_http("http://example.com").flagged


def test_https_not_flagged():
    assert not check_plain_http("https://example.com").flagged


def test_run_structure_checks_returns_five_results():
    results = run_structure_checks("https://example.com")
    assert len(results) == 5