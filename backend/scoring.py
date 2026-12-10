"""Phase 6: combine the signals into a 0-100 score and a verdict.

WEIGHTS are the accepted table. If the guide changes a value, change it here
and in the matching test in tests/test_scoring.py.
"""
from dataclasses import dataclass
from typing import Iterable

from backend.feeds import LISTED, UNKNOWN, FeedVerdict
from backend.tls_checks import TLSResult
from backend.url_checks import CheckResult

WEIGHTS = {
    "tls_invalid": 40,
    "typosquatting": 35,
    "combosquatting": 30,
    "raw_ip": 25,
    "at_symbol": 25,
    "plain_http": 15,
    "subdomains": 10,
    "hyphens": 10,
    "tls_unknown": 5,
}
FEED_LISTED_SCORE = 100
UNKNOWN_FEED_FLOOR = 20  # added rule: if no feed could answer, the verdict is never Safe
SAFE_MAX = 19
CAUTION_MAX = 49
MAX_SCORE = 100


@dataclass(frozen=True)
class RiskResult:
    score: int
    verdict: str
    reasons: tuple


def verdict_for(score: int) -> str:
    if score <= SAFE_MAX:
        return "Safe"
    if score <= CAUTION_MAX:
        return "Caution"
    return "Suspicious"


def score_signals(
    structure: Iterable[CheckResult],
    lookalike: Iterable[CheckResult],
    tls: TLSResult,
    feed: FeedVerdict,
) -> RiskResult:
    reasons = []
    points = 0

    if feed.status == LISTED:
        points = FEED_LISTED_SCORE
        reasons.append(feed.reason)

    for check in list(structure) + list(lookalike):
        if check.flagged:
            points += WEIGHTS[check.name]
            reasons.append(check.reason)

    if tls.status == "invalid":
        points += WEIGHTS["tls_invalid"]
        reasons.append(tls.reason)
    elif tls.status == "unknown":
        points += WEIGHTS["tls_unknown"]
        reasons.append(tls.reason)

    if feed.status == UNKNOWN:
        reasons.append("No threat feed could answer, so the site could not be checked against known phishing lists.")
        points = max(points, UNKNOWN_FEED_FLOOR)

    score = min(points, MAX_SCORE)
    if not reasons:
        reasons.append("No risk signals found.")
    unique_reasons = tuple(dict.fromkeys(reasons))  # remove duplicates, keep order
    return RiskResult(score, verdict_for(score), unique_reasons)