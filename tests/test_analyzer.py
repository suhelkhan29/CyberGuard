from backend.analyzer import analyze_url
from backend.feeds import LISTED, NOT_LISTED, FeedResult
from backend.tls_checks import TLSResult

NOT_HTTPS = lambda url: TLSResult("not_applicable", "not HTTPS")
VALID = lambda url: TLSResult("valid", "valid")


def clean_feed(url):
    return FeedResult("Fake", NOT_LISTED, "not listed")


def listed_feed(url):
    return FeedResult("Fake", LISTED, "listed by fake feed")


def test_clean_site_is_safe():
    result = analyze_url("https://example.com", tls_check=VALID,
                         providers=[("Fake", clean_feed)], cache=None)
    assert result.verdict == "Safe"
    assert result.score == 0


def test_raw_ip_over_plain_http_is_caution_or_higher():
    # raw IP (25) + plain HTTP (15) = 40, so Caution
    result = analyze_url("http://192.168.0.1/login", tls_check=NOT_HTTPS,
                         providers=[("Fake", clean_feed)], cache=None)
    assert result.score == 40
    assert result.verdict == "Caution"


def test_listed_by_feed_is_suspicious():
    result = analyze_url("https://example.com", tls_check=VALID,
                         providers=[("Fake", listed_feed)], cache=None)
    assert result.score == 100
    assert result.verdict == "Suspicious"
    assert result.reasons[0] == "listed by fake feed"