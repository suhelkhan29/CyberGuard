"""Phase 5: threat-feed lookups with a fallback chain and a cache.

Each feed returns one status:
  listed       the feed reports the URL as phishing
  not_listed   the feed answered and does not list the URL
  unavailable  no answer (missing key, timeout, rate limit, bad response)

Chain modes:
  first_answer   (default) a listed or not_listed answer is final;
                 an unavailable answer moves on to the next feed
  first_listing  keep checking until a feed lists the URL (more coverage, more API calls)

If every feed is unavailable the overall status is "unknown", which is never treated as safe.
"""
import base64
import os
import time
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Callable, Optional

import httpx
from dotenv import load_dotenv

from backend.cache import FeedCache

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

TIMEOUT_SECONDS = 8
USER_AGENT = "CyberGuard-student-project/0.1"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls/{}"
PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_FILE = ROOT / "data" / "feeds" / "openphish.txt"
OPENPHISH_MAX_AGE = 12 * 3600  # OpenPhish Community feed is refreshed about every 12 hours

LISTED, NOT_LISTED, UNAVAILABLE, UNKNOWN = "listed", "not_listed", "unavailable", "unknown"
FIRST_ANSWER, FIRST_LISTING = "first_answer", "first_listing"


@dataclass(frozen=True)
class FeedResult:
    feed: str
    status: str
    reason: str


@dataclass(frozen=True)
class FeedVerdict:
    status: str
    source: str
    reason: str
    tried: tuple
    from_cache: bool = False


# ---------- URLhaus (needs Auth-Key) ----------
def urlhaus_lookup(url: str, auth_key: str, post=httpx.post) -> FeedResult:
    name = "URLhaus"
    try:
        response = post(URLHAUS_URL, data={"url": url},
                        headers={"Auth-Key": auth_key, "User-Agent": USER_AGENT},
                        timeout=TIMEOUT_SECONDS)
    except httpx.HTTPError as error:
        return FeedResult(name, UNAVAILABLE, f"could not reach URLhaus ({error.__class__.__name__})")
    if response.status_code != 200:
        return FeedResult(name, UNAVAILABLE, f"URLhaus returned HTTP {response.status_code}")
    try:
        status = response.json().get("query_status")
    except ValueError:
        return FeedResult(name, UNAVAILABLE, "URLhaus returned an unreadable response")
    if status == "ok":
        return FeedResult(name, LISTED, "URLhaus lists this URL as malicious")
    if status == "no_results":
        return FeedResult(name, NOT_LISTED, "URLhaus does not list this URL")
    return FeedResult(name, UNAVAILABLE, f"URLhaus returned an unexpected status ({status})")


# ---------- VirusTotal (needs API key, 4 requests per minute on the free tier) ----------
def virustotal_url_id(url: str) -> str:
    """VirusTotal v3 identifies a URL by its URL-safe base64 encoding, without '=' padding."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

VT_MIN_VENDORS = 3  # one or two vendor flags are often false positives, so they don't count as listed
def virustotal_lookup(url: str, api_key: str, get=httpx.get) -> FeedResult:
    name = "VirusTotal"
    try:
        response = get(VIRUSTOTAL_URL.format(virustotal_url_id(url)),
                       headers={"x-apikey": api_key, "User-Agent": USER_AGENT},
                       timeout=TIMEOUT_SECONDS)
    except httpx.HTTPError as error:
        return FeedResult(name, UNAVAILABLE, f"could not reach VirusTotal ({error.__class__.__name__})")
    if response.status_code == 404:
        return FeedResult(name, UNAVAILABLE, "VirusTotal has no report for this URL yet")
    if response.status_code == 429:
        return FeedResult(name, UNAVAILABLE, "VirusTotal rate limit reached (4 requests per minute)")
    if response.status_code != 200:
        return FeedResult(name, UNAVAILABLE, f"VirusTotal returned HTTP {response.status_code}")
    try:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    except (ValueError, KeyError, TypeError):
        return FeedResult(name, UNAVAILABLE, "VirusTotal returned an unreadable response")
    malicious = stats.get("malicious", 0)
    if malicious >= VT_MIN_VENDORS:
        return FeedResult(name, LISTED, f"{malicious} security vendors flag this URL as malicious")
    if malicious > 0:
        return FeedResult(name, NOT_LISTED,
                          f"only {malicious} vendor(s) flag this URL, below the {VT_MIN_VENDORS}-vendor threshold")
    return FeedResult(name, NOT_LISTED, "VirusTotal has a report and no vendor flags this URL")


# ---------- OpenPhish Community feed (no key, downloaded and matched locally) ----------
def _normalise(url: str) -> str:
    return url.strip().lower().rstrip("/")


def _download_openphish() -> str:
    response = httpx.get(OPENPHISH_FEED_URL, headers={"User-Agent": USER_AGENT},
                         timeout=TIMEOUT_SECONDS, follow_redirects=True)
    response.raise_for_status()
    return response.text


def openphish_lookup(url: str, path=OPENPHISH_FILE, max_age: int = OPENPHISH_MAX_AGE,
                     download: Optional[Callable[[], str]] = None,
                     now: Optional[float] = None) -> FeedResult:
    name = "OpenPhish"
    path = Path(path)
    now = time.time() if now is None else now
    if not path.exists() or now - path.stat().st_mtime > max_age:
        try:
            text = (download or _download_openphish)()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except httpx.HTTPError as error:
            if not path.exists():
                return FeedResult(name, UNAVAILABLE,
                                  f"could not download the OpenPhish feed ({error.__class__.__name__})")
            # Otherwise keep using the older copy that is already on disk.
    entries = {_normalise(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}
    if _normalise(url) in entries:
        return FeedResult(name, LISTED, "OpenPhish lists this URL as phishing")
    return FeedResult(name, NOT_LISTED, "OpenPhish does not list this URL")


# ---------- PhishTank (optional, off by default) ----------
def phishtank_lookup(url: str, username: str, app_key: Optional[str] = None, post=httpx.post) -> FeedResult:
    name = "PhishTank"
    data = {"url": url, "format": "json"}
    if app_key:
        data["app_key"] = app_key
    try:
        response = post(PHISHTANK_URL, data=data,
                        headers={"User-Agent": f"phishtank/{username}"}, timeout=TIMEOUT_SECONDS)
    except httpx.HTTPError as error:
        return FeedResult(name, UNAVAILABLE, f"could not reach PhishTank ({error.__class__.__name__})")
    if response.status_code == 509:
        return FeedResult(name, UNAVAILABLE, "PhishTank rate limit reached (HTTP 509)")
    if response.status_code != 200:
        return FeedResult(name, UNAVAILABLE, f"PhishTank returned HTTP {response.status_code}")
    try:
        results = response.json()["results"]
    except (ValueError, KeyError, TypeError):
        return FeedResult(name, UNAVAILABLE, "PhishTank returned an unreadable response")
    if results.get("in_database") and str(results.get("valid")).lower() in ("y", "true"):
        return FeedResult(name, LISTED, "PhishTank lists this URL as a confirmed phish")
    return FeedResult(name, NOT_LISTED, "PhishTank does not list this URL")


# ---------- Chain ----------
def default_providers() -> list:
    """Order: free local feed first, then keyed feeds. Feeds without a key are left out."""
    providers = [("OpenPhish", openphish_lookup)]
    urlhaus_key = os.getenv("URLHAUS_AUTH_KEY")
    if urlhaus_key:
        providers.append(("URLhaus", partial(urlhaus_lookup, auth_key=urlhaus_key)))
    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    if vt_key:
        providers.append(("VirusTotal", partial(virustotal_lookup, api_key=vt_key)))
    username = os.getenv("PHISHTANK_USERNAME")
    if os.getenv("ENABLE_PHISHTANK") == "1" and username:
        providers.append(("PhishTank", partial(phishtank_lookup, username=username,
                                               app_key=os.getenv("PHISHTANK_APP_KEY"))))
    return providers


def _verdict_to_dict(verdict: FeedVerdict) -> dict:
    return {"status": verdict.status, "source": verdict.source, "reason": verdict.reason,
            "tried": [asdict(item) for item in verdict.tried]}


def _dict_to_verdict(data: dict) -> FeedVerdict:
    return FeedVerdict(data["status"], data["source"], data["reason"],
                       tuple(FeedResult(**item) for item in data["tried"]), from_cache=True)


def run_chain(url: str, providers, mode: str = FIRST_LISTING,
              cache: Optional[FeedCache] = None, now: Optional[float] = None) -> FeedVerdict:
    if cache is not None:
        cached = cache.get(url, now)
        if cached is not None:
            return _dict_to_verdict(cached)

    tried = []
    answered = False
    verdict = None
    for _name, check in providers:
        result = check(url)
        tried.append(result)
        if result.status == LISTED:
            verdict = FeedVerdict(LISTED, result.feed, result.reason, tuple(tried))
            break
        if result.status == NOT_LISTED:
            answered = True
            if mode == FIRST_ANSWER:
                verdict = FeedVerdict(NOT_LISTED, result.feed, result.reason, tuple(tried))
                break
    if verdict is None:
        if answered:
            verdict = FeedVerdict(NOT_LISTED, "all feeds that answered",
                                  "no feed that answered lists this URL", tuple(tried))
        else:
            verdict = FeedVerdict(UNKNOWN, "none",
                                  "no feed could answer, so the URL could not be checked", tuple(tried))

    if cache is not None and verdict.status in (LISTED, NOT_LISTED):
        cache.put(url, _verdict_to_dict(verdict), now)
    return verdict