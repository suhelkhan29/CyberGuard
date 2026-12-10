"""Phase 6: run every check on a URL and return the scored result."""
from backend.cache import FeedCache
from backend.feeds import default_providers, run_chain
from backend.lookalike import run_lookalike_checks
from backend.scoring import RiskResult, score_signals
from backend.tls_checks import check_tls
from backend.url_checks import run_structure_checks


def analyze_url(
    url: str,
    *,
    tls_check=check_tls,
    providers=None,
    cache: FeedCache = None,
    brands=None,
    trust_words=None,
) -> RiskResult:
    structure = run_structure_checks(url)
    lookalike = run_lookalike_checks(url, brands=brands, trust_words=trust_words)
    tls = tls_check(url)
    chain = default_providers() if providers is None else providers
    feed = run_chain(url, chain, cache=cache)
    return score_signals(structure, lookalike, tls, feed)