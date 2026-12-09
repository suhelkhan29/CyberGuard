import pytest

from backend.lookalike import (
    DEFAULT_BRANDS_FILE,
    check_combosquatting,
    check_typosquatting,
    levenshtein,
    load_list,
    run_lookalike_checks,
    similarity,
)

BRANDS = ["google.com", "paypal.com", "amazon.com"]
TRUST = ["login", "secure", "signin", "account"]


def test_levenshtein_known_values():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3
    assert levenshtein("abc", "abc") == 0


def test_similarity_formula():
    # One substitution in a 10-character string: 1.0 - 1/10
    assert similarity("google.com", "goggle.com") == pytest.approx(0.9)


def test_one_letter_swap_flagged():
    assert check_typosquatting("https://goog1e.com", BRANDS).flagged


def test_extra_letter_flagged():
    assert check_typosquatting("https://gooogle.com", BRANDS).flagged


def test_exact_brand_not_flagged():
    assert not check_typosquatting("https://google.com", BRANDS).flagged


def test_unrelated_domain_not_flagged():
    assert not check_typosquatting("https://example.org", BRANDS).flagged


def test_brand_subdomain_not_flagged():
    assert not check_typosquatting("https://login.google.com", BRANDS).flagged


def test_combosquat_flagged():
    assert check_combosquatting("https://google-login.com", BRANDS, TRUST).flagged


def test_combosquat_without_trust_word_not_flagged():
    assert not check_combosquatting("https://googleapis.com", BRANDS, TRUST).flagged


def test_brand_itself_not_combosquat():
    assert not check_combosquatting("https://google.com", BRANDS, TRUST).flagged


def test_default_brand_file_loads():
    assert "google.com" in load_list(DEFAULT_BRANDS_FILE)


def test_run_returns_two_checks():
    assert len(run_lookalike_checks("https://example.com")) == 2

def test_default_trust_words_exclude_common_words():
    from backend.lookalike import DEFAULT_TRUST_WORDS_FILE, load_list

    words = load_list(DEFAULT_TRUST_WORDS_FILE)
    assert "update" not in words
    assert "support" not in words