import logging
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, field_validator

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("cyberguard")

app = FastAPI(title="CyberGuard Backend", version="0.1.0")


class AnalyzeRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        value = value.strip()
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("URL must start with http:// or https:// and include a host")
        return value


class AnalyzeResponse(BaseModel):
    url: str
    score: int
    verdict: str
    reasons: list[str]


@app.post("/api/analyze/url", response_model=AnalyzeResponse)
def analyze_url(request: AnalyzeRequest) -> AnalyzeResponse:
    log.info("Analyzing URL: %s", request.url)
    # Placeholder: real checks are added in Phases 2 to 6.
    return AnalyzeResponse(
        url=request.url,
        score=0,
        verdict="Unknown",
        reasons=["Analysis not yet implemented"],
    )