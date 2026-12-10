import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.scoring import RiskResult

client = TestClient(main.app)


@pytest.fixture(autouse=True)
def fake_analysis(monkeypatch):
    """Replace the real analysis so these tests run offline."""
    monkeypatch.setattr(main, "FeedCache", lambda: None)
    monkeypatch.setattr(
        main, "analyze_url",
        lambda url, cache=None: RiskResult(0, "Safe", ("No risk signals found.",)),
    )


def test_valid_url_returns_response():
    response = client.post("/api/analyze/url", json={"url": "https://example.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["url"] == "https://example.com"
    assert body["verdict"] == "Safe"
    assert body["score"] == 0


def test_result_comes_from_analysis(monkeypatch):
    monkeypatch.setattr(
        main, "analyze_url",
        lambda url, cache=None: RiskResult(100, "Suspicious", ("URLhaus lists this URL",)),
    )
    body = client.post("/api/analyze/url", json={"url": "https://bad.example"}).json()
    assert body["score"] == 100
    assert body["verdict"] == "Suspicious"
    assert body["reasons"] == ["URLhaus lists this URL"]


def test_missing_scheme_is_rejected():
    response = client.post("/api/analyze/url", json={"url": "example.com"})
    assert response.status_code == 422


def test_empty_url_is_rejected():
    response = client.post("/api/analyze/url", json={"url": ""})
    assert response.status_code == 422