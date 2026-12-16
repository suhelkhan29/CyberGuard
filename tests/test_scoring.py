from backend.feeds import LISTED, NOT_LISTED, UNKNOWN, FeedVerdict
from backend.scoring import CAUTION, SAFE, SUSPICIOUS, score_signals
from backend.tls_checks import TLSResult
from backend.url_checks import CheckResult

STRUCTURE = ["raw_ip", "at_symbol", "subdomains", "hyphens", "plain_http"]
LOOKALIKE = ["typosquatting", "combosquatting"]
TLS_VALID = TLSResult("valid", "The certificate is valid.")
TLS_NOT_APPLICABLE = TLSResult("not_applicable", "The site does not use HTTPS.")
FEED_CLEAN = FeedVerdict(NOT_LISTED, "OpenPhish", "OpenPhish does not list this URL", ())
FEED_LISTED = FeedVerdict(LISTED, "URLhaus", "URLhaus lists this URL as malicious", ())
FEED_UNKNOWN = FeedVerdict(UNKNOWN, "none", "no feed could answer", ())


def run(flagged=(), tls=TLS_VALID, feed=FEED_CLEAN):
    structure = [CheckResult(n, n in flagged, f"{n} reason") for n in STRUCTURE]
    lookalike = [CheckResult(n, n in flagged, f"{n} reason") for n in LOOKALIKE]
    return score_signals(structure, lookalike, tls, feed)


def test_no_signals_is_safe():
    result = run()
    assert result.verdict == SAFE
    assert result.reasons == ("No risk signals found.",)


def test_single_low_signal_is_safe():
    assert run({"plain_http"}, TLS_NOT_APPLICABLE).verdict == SAFE


def test_two_low_signals_are_caution():
    assert run({"plain_http", "hyphens"}, TLS_NOT_APPLICABLE).verdict == CAUTION


def test_unknown_certificate_alone_is_safe():
    assert run(tls=TLSResult("unknown", "timed out")).verdict == SAFE


def test_one_medium_signal_is_caution():
    assert run({"raw_ip"}).verdict == CAUTION


def test_two_medium_signals_are_suspicious():
    assert run({"raw_ip", "at_symbol"}).verdict == SUSPICIOUS


def test_typosquatting_alone_is_suspicious():
    assert run({"typosquatting"}).verdict == SUSPICIOUS


def test_combosquatting_alone_is_suspicious():
    assert run({"combosquatting"}).verdict == SUSPICIOUS


def test_invalid_certificate_alone_is_suspicious():
    result = run(tls=TLSResult("invalid", "The certificate was issued for a different host name."))
    assert result.verdict == SUSPICIOUS


def test_feed_listing_is_suspicious_and_shown_first():
    result = run(feed=FEED_LISTED)
    assert result.verdict == SUSPICIOUS
    assert result.reasons[0] == "URLhaus lists this URL as malicious"


def test_unknown_feed_is_never_safe():
    result = run(feed=FEED_UNKNOWN)
    assert result.verdict == CAUTION
    assert any("No threat feed" in reason for reason in result.reasons)


def test_unknown_feed_with_high_signal_is_still_suspicious():
    assert run({"typosquatting"}, feed=FEED_UNKNOWN).verdict == SUSPICIOUS


def test_unknown_feed_with_one_low_signal_is_caution():
    assert run({"plain_http"}, TLS_NOT_APPLICABLE, FEED_UNKNOWN).verdict == CAUTION


def test_result_has_no_score():
    assert not hasattr(run(), "score")