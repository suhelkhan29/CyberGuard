"""Phase 2: URL structure checks. Pure functions, no endpoint changes yet."""
import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

import tldextract

# Placeholder thresholds. Confirm these values before Phase 6.
MAX_SUBDOMAIN_LABELS = 3   # more labels than this before the brand is flagged
MAX_HYPHENS = 1            # 2 or more hyphens in the registered name is flagged


@dataclass(frozen=True)
class CheckResult:
    name: str
    flagged: bool
    reason: str


def _host(url: str) -> str:
    return urlparse(url).hostname or ""


def check_raw_ip(url: str) -> CheckResult:
    host = _host(url)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return CheckResult("raw_ip", False, "The address uses a domain name.")
    return CheckResult(
        "raw_ip", True,
        f"The address is a number ({host}), not a domain name. Legitimate sites rarely do this.",
    )


def check_at_symbol(url: str) -> CheckResult:
    parsed = urlparse(url)
    if parsed.username is not None or "@" in parsed.netloc:
        return CheckResult(
            "at_symbol", True,
            "The address contains '@'. Browsers ignore everything before it, so the link may lead to a different site than it appears to.",
        )
    return CheckResult("at_symbol", False, "The address does not contain '@'.")


def check_subdomains(url: str) -> CheckResult:
    subdomain = tldextract.extract(_host(url)).subdomain
    count = len(subdomain.split(".")) if subdomain else 0
    if count > MAX_SUBDOMAIN_LABELS:
        return CheckResult(
            "subdomains", True,
            f"The address has {count} subdomain levels. Attackers use long chains to hide the real domain.",
        )
    return CheckResult("subdomains", False, "The number of subdomains is normal.")


def check_hyphens(url: str) -> CheckResult:
    hyphens = tldextract.extract(_host(url)).domain.count("-")
    if hyphens > MAX_HYPHENS:
        return CheckResult(
            "hyphens", True,
            f"The domain name contains {hyphens} hyphens. Phishing sites often join words like 'secure-login' to look official.",
        )
    return CheckResult("hyphens", False, "The domain name has a normal number of hyphens.")


def check_plain_http(url: str) -> CheckResult:
    if urlparse(url).scheme == "http":
        return CheckResult(
            "plain_http", True,
            "The site uses HTTP, so anything you type is sent without encryption.",
        )
    return CheckResult("plain_http", False, "The site uses HTTPS.")


def run_structure_checks(url: str) -> list[CheckResult]:
    return [
        check_raw_ip(url),
        check_at_symbol(url),
        check_subdomains(url),
        check_hyphens(url),
        check_plain_http(url),
    ]