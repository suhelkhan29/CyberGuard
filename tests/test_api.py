from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_valid_url_returns_response():
    response = client.post("/api/analyze/url", json={"url": "https://example.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["url"] == "https://example.com"
    assert body["verdict"] == "Unknown"


def test_missing_scheme_is_rejected():
    response = client.post("/api/analyze/url", json={"url": "example.com"})
    assert response.status_code == 422


def test_empty_url_is_rejected():
    response = client.post("/api/analyze/url", json={"url": ""})
    assert response.status_code == 422