from backend.feeds import LISTED, NOT_LISTED, UNKNOWN, FeedVerdict
from backend.scoring import WEIGHTS, score_signals, verdict_for
from backend.tls_checks import TLSResult
from backend.url_checks import CheckResult

STRUCTURE_NAMES = ["raw_ip", "at_symbol", "subdomains", "hyphens", "plain_http"]
LOOKALIKE_NAMES = ["typosquatting", "combosquatting"]
TLS_VALID = TLSResult("valid", "The certificate is valid.")
TLS_NOT_APPLICABLE = TLSResult("not_applicable", "The site does not use HTTPS.")
FEED_CLEAN = FeedVerdict(NOT_LISTED, "OpenPhish", "OpenPhish does not list this URL", ())
FEED_LISTED = FeedVerdict(LISTED, "URLhaus", "URLhaus lists this URL as malicious", ())
FEED_UNKNOWN = FeedVerdict(UNKNOWN, "none", "no feed could answer", ())


def checks(flagged=()):
    """Return (structure, lookalike) check lists, with the named checks flagged."""
    structure = [CheckResult(n, n in flagged, f"{n} reason") for n in STRUCTURE_NAMES]
    lookalike = [CheckResult(n, n in flagged, f"{n} reason") for n in LOOKALIKE_NAMES]
    return structure, lookalike


def test_weights_match_accepted_table():
    assert WEIGHTS == {
        "tls_invalid": 40, "typosquatting": 35, "combosquatting": 30,
        "raw_ip": 25, "at_symbol": 25, "plain_http": 15,
        "subdomains": 10, "hyphens": 10, "tls_unknown": 5,
    }


def test_verdict_bands():
    assert verdict_for(0) == "Safe" and verdict_for(19) == "Safe"
    assert verdict_for(20) == "Caution" and verdict_for(49) == "Caution"
    assert verdict_for(50) == "Suspicious" and verdict_for(100) == "Suspicious"


def test_clean_url_is_safe_with_zero_score():
    structure, lookalike = checks()
    result = score_signals(structure, lookalike, TLS_VALID, FEED_CLEAN)
    assert result.score == 0
    assert result.verdict == "Safe"
    assert result.reasons == ("No risk signals found.",)


def test_plain_http_alone_is_still_safe():
    structure, lookalike = checks({"plain_http"})
    result = score_signals(structure, lookalike, TLS_NOT_APPLICABLE, FEED_CLEAN)
    assert result.score == 15
    assert result.verdict == "Safe"


def test_typosquatting_alone_is_caution():
    structure, lookalike = checks({"typosquatting"})
    result = score_signals(structure, lookalike, TLS_VALID, FEED_CLEAN)
    assert result.score == 35
    assert result.verdict == "Caution"


def test_typosquatting_with_invalid_certificate_is_suspicious():
    structure, lookalike = checks({"typosquatting"})
    bad_tls = TLSResult("invalid", "The certificate was issued for a different host name.")
    result = score_signals(structure, lookalike, bad_tls, FEED_CLEAN)
    assert result.score == 75
    assert result.verdict == "Suspicious"
    assert "different host name" in " ".join(result.reasons)


def test_feed_listing_gives_score_100_and_lists_its_reason_first():
    structure, lookalike = checks()
    result = score_signals(structure, lookalike, TLS_VALID, FEED_LISTED)
    assert result.score == 100
    assert result.verdict == "Suspicious"
    assert result.reasons[0] == "URLhaus lists this URL as malicious"


def test_score_is_capped_at_100():
    structure, lookalike = checks({"raw_ip", "at_symbol", "typosquatting", "combosquatting"})
    bad_tls = TLSResult("invalid", "invalid")
    result = score_signals(structure, lookalike, bad_tls, FEED_CLEAN)
    assert result.score == 100  # 25 + 25 + 35 + 30 + 40 = 155, capped


def test_unknown_tls_adds_five_points():
    structure, lookalike = checks()
    result = score_signals(structure, lookalike, TLSResult("unknown", "timed out"), FEED_CLEAN)
    assert result.score == 5
    assert result.verdict == "Safe"


def test_no_feed_answer_is_never_safe():
    structure, lookalike = checks()
    result = score_signals(structure, lookalike, TLS_VALID, FEED_UNKNOWN)
    assert result.score == 20
    assert result.verdict == "Caution"
    assert any("could not be checked" in reason or "No threat feed" in reason for reason in result.reasons)