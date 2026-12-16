"""Tier-based verdicts. Threats are ranked, not numbered.

High   : strong evidence of impersonation
Medium : suspicious structure
Low    : weak signals, common on legitimate sites

Rules, in order:
  a feed listing, or any High signal          -> Suspicious
  two or more Medium signals                  -> Suspicious
  one Medium signal                           -> Caution
  two or more Low signals                     -> Caution
  one Low signal, or no signals               -> Safe
  no feed could answer: Safe becomes Caution  (never Safe when unchecked)
"""
from dataclasses import dataclass

from backend.feeds import LISTED, UNKNOWN, FeedVerdict
from backend.tls_checks import TLSResult
from backend.url_checks import CheckResult

SAFE, CAUTION, SUSPICIOUS = "Safe", "Caution", "Suspicious"

HIGH = {"tls_invalid", "typosquatting", "combosquatting"}
MEDIUM = {"raw_ip", "at_symbol"}
LOW = {"plain_http", "subdomains", "hyphens", "tls_unknown"}

NO_FEED_REASON = "No threat feed could answer, so the site could not be checked against known phishing lists."
NO_SIGNALS = "No risk signals found."


@dataclass(frozen=True)
class RiskResult:
    verdict: str
    reasons: tuple


def _signals(structure, lookalike, tls: TLSResult):
    """Return (name, reason) for every flagged signal."""
    found = [(check.name, check.reason) for check in list(structure) + list(lookalike) if check.flagged]
    if tls.status == "invalid":
        found.append(("tls_invalid", tls.reason))
    elif tls.status == "unknown":
        found.append(("tls_unknown", tls.reason))
    return found


def score_signals(structure, lookalike, tls: TLSResult, feed: FeedVerdict) -> RiskResult:
    signals = _signals(structure, lookalike, tls)
    high = [reason for name, reason in signals if name in HIGH]
    medium = [reason for name, reason in signals if name in MEDIUM]
    low = [reason for name, reason in signals if name in LOW]

    listed = feed.status == LISTED
    if listed or high:
        verdict = SUSPICIOUS
    elif len(medium) >= 2:
        verdict = SUSPICIOUS
    elif len(medium) == 1:
        verdict = CAUTION
    elif len(low) >= 2:
        verdict = CAUTION
    else:
        verdict = SAFE

    reasons = []
    if listed:
        reasons.append(feed.reason)
    reasons += high + medium + low

    if feed.status == UNKNOWN:
        reasons.append(NO_FEED_REASON)
        if verdict == SAFE:
            verdict = CAUTION

    if not reasons:
        reasons.append(NO_SIGNALS)
    return RiskResult(verdict, tuple(dict.fromkeys(reasons)))