import base64
import os
import time

import httpx
import pytest

from backend.cache import FeedCache
from backend.feeds import (
    FIRST_ANSWER,
    FIRST_LISTING,
    LISTED,
    NOT_LISTED,
    UNAVAILABLE,
    UNKNOWN,
    FeedResult,
    default_providers,
    openphish_lookup,
    phishtank_lookup,
    run_chain,
    urlhaus_lookup,
    virustotal_lookup,
    virustotal_url_id,
)


class FakeResponse:
    def __init__(self, status_code=200, body=None, bad_json=False):
        self.status_code = status_code
        self._body = body
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._body


def raise_network_error(*args, **kwargs):
    raise httpx.ConnectError("network down")


def fixed(feed, status):
    return lambda url: FeedResult(feed, status, "fixed test result")


def recorder(calls, feed, status):
    def check(url):
        calls.append(feed)
        return FeedResult(feed, status, "recorded test result")
    return check


# ---------- URLhaus ----------
def test_urlhaus_listed():
    post = lambda *a, **k: FakeResponse(200, {"query_status": "ok"})
    assert urlhaus_lookup("https://bad.example", "key", post=post).status == LISTED


def test_urlhaus_not_listed():
    post = lambda *a, **k: FakeResponse(200, {"query_status": "no_results"})
    assert urlhaus_lookup("https://fine.example", "key", post=post).status == NOT_LISTED


def test_urlhaus_server_error_is_unavailable():
    post = lambda *a, **k: FakeResponse(500)
    assert urlhaus_lookup("https://x.example", "key", post=post).status == UNAVAILABLE


def test_urlhaus_network_error_is_unavailable():
    assert urlhaus_lookup("https://x.example", "key", post=raise_network_error).status == UNAVAILABLE


# ---------- VirusTotal ----------
def test_virustotal_url_id_has_no_padding():
    url = "https://example.com/"
    expected = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    assert virustotal_url_id(url) == expected
    assert not virustotal_url_id(url).endswith("=")


def test_virustotal_flagged_is_listed():
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 60}}}}
    get = lambda *a, **k: FakeResponse(200, body)
    assert virustotal_lookup("https://bad.example", "key", get=get).status == LISTED

def test_virustotal_single_vendor_is_not_listed():
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 70}}}}
    get = lambda *a, **k: FakeResponse(200, body)
    result = virustotal_lookup("https://maybe.example", "key", get=get)
    assert result.status == NOT_LISTED
    assert "below the 3-vendor threshold" in result.reason

def test_virustotal_clean_is_not_listed():
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}
    get = lambda *a, **k: FakeResponse(200, body)
    assert virustotal_lookup("https://fine.example", "key", get=get).status == NOT_LISTED


def test_virustotal_no_report_is_unavailable():
    get = lambda *a, **k: FakeResponse(404)
    assert virustotal_lookup("https://new.example", "key", get=get).status == UNAVAILABLE


def test_virustotal_rate_limit_is_unavailable():
    get = lambda *a, **k: FakeResponse(429)
    assert virustotal_lookup("https://x.example", "key", get=get).status == UNAVAILABLE


# ---------- OpenPhish (local file) ----------
def no_download():
    raise AssertionError("the feed should not be downloaded when the local copy is fresh")


def test_openphish_listed_from_fresh_file(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text("https://bad.example/login\nhttps://other.example/\n", encoding="utf-8")
    result = openphish_lookup("https://bad.example/login", path=path, download=no_download)
    assert result.status == LISTED


def test_openphish_not_listed_from_fresh_file(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text("https://bad.example/login\n", encoding="utf-8")
    result = openphish_lookup("https://fine.example/", path=path, download=no_download)
    assert result.status == NOT_LISTED


def test_openphish_refreshes_stale_file(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text("https://old.example/\n", encoding="utf-8")
    os.utime(path, (0, 0))  # make the file look years old
    result = openphish_lookup("https://new.example/", path=path,
                              download=lambda: "https://new.example/\n")
    assert result.status == LISTED


def test_openphish_uses_old_copy_when_download_fails(tmp_path):
    path = tmp_path / "feed.txt"
    path.write_text("https://bad.example/login\n", encoding="utf-8")
    os.utime(path, (0, 0))
    def failing_download():
        raise httpx.ConnectError("down")
    result = openphish_lookup("https://bad.example/login", path=path, download=failing_download)
    assert result.status == LISTED


def test_openphish_unavailable_when_no_copy_and_download_fails(tmp_path):
    path = tmp_path / "missing.txt"
    def failing_download():
        raise httpx.ConnectError("down")
    result = openphish_lookup("https://x.example/", path=path, download=failing_download)
    assert result.status == UNAVAILABLE


# ---------- PhishTank (optional) ----------
def test_phishtank_listed():
    post = lambda *a, **k: FakeResponse(200, {"results": {"in_database": True, "valid": "y"}})
    assert phishtank_lookup("https://bad.example", "someone", post=post).status == LISTED


def test_phishtank_rate_limit_is_unavailable():
    post = lambda *a, **k: FakeResponse(509)
    assert phishtank_lookup("https://x.example", "someone", post=post).status == UNAVAILABLE


def test_phishtank_unconfirmed_is_not_listed():
    post = lambda *a, **k: FakeResponse(200, {"results": {"in_database": False}})
    assert phishtank_lookup("https://fine.example", "someone", post=post).status == NOT_LISTED


# ---------- Chain ----------
def test_chain_stops_on_first_answer():
    calls = []
    providers = [("URLhaus", recorder(calls, "URLhaus", NOT_LISTED)),
                 ("VirusTotal", recorder(calls, "VirusTotal", LISTED))]
    verdict = run_chain("https://x.example", providers, mode=FIRST_ANSWER)
    assert verdict.status == NOT_LISTED
    assert calls == ["URLhaus"]


def test_chain_moves_on_when_unavailable():
    calls = []
    providers = [("URLhaus", recorder(calls, "URLhaus", UNAVAILABLE)),
                 ("VirusTotal", recorder(calls, "VirusTotal", NOT_LISTED))]
    verdict = run_chain("https://x.example", providers, mode=FIRST_ANSWER)
    assert verdict.status == NOT_LISTED
    assert verdict.source == "VirusTotal"
    assert calls == ["URLhaus", "VirusTotal"]


def test_chain_first_listing_keeps_checking():
    calls = []
    providers = [("URLhaus", recorder(calls, "URLhaus", NOT_LISTED)),
                 ("VirusTotal", recorder(calls, "VirusTotal", LISTED))]
    verdict = run_chain("https://x.example", providers, mode=FIRST_LISTING)
    assert verdict.status == LISTED
    assert verdict.source == "VirusTotal"
    assert calls == ["URLhaus", "VirusTotal"]


def test_chain_all_unavailable_is_unknown():
    providers = [("URLhaus", fixed("URLhaus", UNAVAILABLE)),
                 ("VirusTotal", fixed("VirusTotal", UNAVAILABLE))]
    assert run_chain("https://x.example", providers).status == UNKNOWN


# ---------- Cache ----------
def test_cache_round_trip(tmp_path):
    cache = FeedCache(tmp_path / "cache.db", ttl=60)
    cache.put("https://x.example", {"status": "listed"}, now=1000)
    assert cache.get("https://x.example", now=1001) == {"status": "listed"}


def test_cache_entry_expires(tmp_path):
    cache = FeedCache(tmp_path / "cache.db", ttl=60)
    cache.put("https://x.example", {"status": "listed"}, now=1000)
    assert cache.get("https://x.example", now=1000 + 61) is None


def test_chain_uses_cache(tmp_path):
    cache = FeedCache(tmp_path / "cache.db", ttl=3600)
    calls = []
    providers = [("URLhaus", recorder(calls, "URLhaus", LISTED))]
    first = run_chain("https://bad.example", providers, cache=cache)
    second = run_chain("https://bad.example", providers, cache=cache)
    assert first.status == LISTED and not first.from_cache
    assert second.status == LISTED and second.from_cache
    assert calls == ["URLhaus"]  # the second run did not call the feed again


# ---------- Configuration ----------
def test_default_providers_follow_env(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ENABLE_PHISHTANK", raising=False)
    names = [name for name, _ in default_providers()]
    assert names == ["OpenPhish", "URLhaus"]

def test_default_mode_keeps_checking_after_not_listed():
    calls = []
    providers = [("URLhaus", recorder(calls, "URLhaus", NOT_LISTED)),
                 ("OpenPhish", recorder(calls, "OpenPhish", LISTED))]
    verdict = run_chain("https://x.example", providers)
    assert verdict.status == LISTED
    assert calls == ["URLhaus", "OpenPhish"]