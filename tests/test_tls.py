import os
import socket
import ssl

import pytest

from backend.tls_checks import _days_until_expiry, _issuer_name, check_tls

NOW = 1_800_000_000  # fixed reference time so the tests are repeatable
FUTURE_CERT = {"notAfter": "Jan  1 00:00:00 2030 GMT",
               "issuer": ((("organizationName", "Test Trust CA"),),)}
PAST_CERT = {"notAfter": "Jan  1 00:00:00 2020 GMT",
             "issuer": ((("organizationName", "Test Trust CA"),),)}


def returns(cert):
    return lambda host: cert


def raises(error):
    def fetcher(host):
        raise error
    return fetcher


def verify_error(message):
    error = ssl.SSLCertVerificationError(1, message)
    error.verify_message = message
    return error


def test_http_is_not_applicable():
    assert check_tls("http://example.com", fetcher=raises(AssertionError), now=NOW).status == "not_applicable"


def test_valid_certificate():
    result = check_tls("https://example.com", fetcher=returns(FUTURE_CERT), now=NOW)
    assert result.status == "valid"
    assert "Test Trust CA" in result.reason


def test_hostname_mismatch_is_invalid():
    result = check_tls("https://example.com", fetcher=raises(verify_error("Hostname mismatch")), now=NOW)
    assert result.status == "invalid"
    assert "different host name" in result.reason


def test_missing_intermediate_is_unknown_not_invalid():
    result = check_tls("https://example.com", fetcher=raises(verify_error("unable to get local issuer certificate")), now=NOW)
    assert result.status == "unknown"
    assert "not proof of a problem" in result.reason


def test_self_signed_is_invalid():
    result = check_tls("https://example.com", fetcher=raises(verify_error("self-signed certificate in certificate chain")), now=NOW)
    assert result.status == "invalid"


def test_expired_verify_message_is_invalid():
    result = check_tls("https://example.com", fetcher=raises(verify_error("certificate has expired")), now=NOW)
    assert result.status == "invalid"
    assert "expired" in result.reason


def test_expired_date_is_invalid():
    result = check_tls("https://example.com", fetcher=returns(PAST_CERT), now=NOW)
    assert result.status == "invalid"
    assert result.days_left < 0


def test_timeout_is_unknown():
    result = check_tls("https://example.com", fetcher=raises(socket.timeout()), now=NOW)
    assert result.status == "unknown"


def test_dns_failure_is_unknown():
    result = check_tls("https://no-such-host.invalid", fetcher=raises(socket.gaierror()), now=NOW)
    assert result.status == "unknown"


def test_connection_refused_is_unknown():
    result = check_tls("https://example.com", fetcher=raises(ConnectionRefusedError()), now=NOW)
    assert result.status == "unknown"


def test_issuer_name_read_from_certificate():
    assert _issuer_name(FUTURE_CERT) == "Test Trust CA"
    assert _issuer_name({}) == "an unnamed issuer"


@pytest.mark.skipif(os.environ.get("RUN_NETWORK_TESTS") != "1",
                    reason="needs internet; set RUN_NETWORK_TESTS=1 to run")
def test_live_google_certificate():
    assert check_tls("https://www.google.com").status == "valid"