"""Phase 3: lookalike domain detection (typosquatting and combosquatting)."""
from pathlib import Path
from urllib.parse import urlparse

import tldextract

from backend.url_checks import CheckResult

SIMILARITY_THRESHOLD = 0.80   # Eq. 5.1 threshold from the report
MIN_BRAND_LABEL_LENGTH = 4    # skip very short brand names, which cause false alarms

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_BRANDS_FILE = DATA_DIR / "brands.txt"
DEFAULT_TRUST_WORDS_FILE = DATA_DIR / "trust_words.txt"


def levenshtein(a: str, b: str) -> int:
    """Minimum number of single-character insertions, deletions or substitutions."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(min(
                previous[j] + 1,          # deletion
                current[j - 1] + 1,       # insertion
                previous[j - 1] + cost,   # substitution
            ))
        previous = current
    return previous[-1]


def similarity(d: str, b: str) -> float:
    """Eq. 5.1: 1.0 - Levenshtein(d, b) / max(|d|, |b|)."""
    longest = max(len(d), len(b))
    if longest == 0:
        return 1.0
    return 1.0 - levenshtein(d, b) / longest


def load_list(path) -> list[str]:
    """Read one entry per line, skipping blank lines and lines starting with #."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    entries = []
    for line in lines:
        line = line.strip().lower()
        if line and not line.startswith("#"):
            entries.append(line)
    return entries


def check_typosquatting(url: str, brands: list[str]) -> CheckResult:
    host = urlparse(url).hostname or ""
    domain = tldextract.extract(host).top_domain_under_public_suffix
    if not domain:
        return CheckResult("typosquatting", False, "No domain name to compare.")
    if not brands:
        return CheckResult("typosquatting", False, "No brand list loaded.")
    if domain in brands:
        return CheckResult("typosquatting", False, f"The domain is the trusted brand {domain}.")

    # The domain is not an exact brand match here, so every edit distance is at least 1.
    best_brand, best_score = max(
        ((brand, similarity(domain, brand)) for brand in brands),
        key=lambda item: item[1],
    )
    if best_score > SIMILARITY_THRESHOLD:
        return CheckResult(
            "typosquatting", True,
            f"The domain {domain} looks very similar to {best_brand} "
            f"(similarity {best_score:.2f}). Attackers register near-identical names to fool people.",
        )
    return CheckResult("typosquatting", False, "The domain does not closely resemble a trusted brand.")


def check_combosquatting(url: str, brands: list[str], trust_words: list[str]) -> CheckResult:
    host = urlparse(url).hostname or ""
    label = tldextract.extract(host).domain
    if not label:
        return CheckResult("combosquatting", False, "No domain name to compare.")

    for brand in brands:
        brand_label = brand.split(".")[0]
        if len(brand_label) < MIN_BRAND_LABEL_LENGTH or label == brand_label:
            continue
        if brand_label in label:
            found = [word for word in trust_words if word in label]
            if found:
                return CheckResult(
                    "combosquatting", True,
                    f"The domain name '{label}' combines the brand '{brand_label}' "
                    f"with the words {', '.join(found)}. This pattern is used to make phishing sites look official.",
                )
    return CheckResult("combosquatting", False, "The domain name does not combine a trusted brand with trust words.")


def run_lookalike_checks(url: str, brands=None, trust_words=None) -> list[CheckResult]:
    if brands is None:
        brands = load_list(DEFAULT_BRANDS_FILE)
    if trust_words is None:
        trust_words = load_list(DEFAULT_TRUST_WORDS_FILE)
    return [
        check_typosquatting(url, brands),
        check_combosquatting(url, brands, trust_words),
    ]