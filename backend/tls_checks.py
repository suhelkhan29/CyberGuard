"""Phase 4: SSL/TLS certificate validation.

Status meanings (used by the scoring in Phase 6):
  valid          trusted, matches the host, not expired
  invalid        clear evidence of a problem (wrong host name, expired, self-signed)
  unknown        could not verify (timeout, DNS failure, connection refused, or the
                 certificate chain could not be built on this computer)
  not_applicable URL is not HTTPS, so there is no certificate to check
"""
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlparse

HTTPS_PORT = 443
TIMEOUT_SECONDS = 5
SECONDS_PER_DAY = 86400


@dataclass(frozen=True)
class TLSResult:
    status: str
    reason: str
    days_left: Optional[int] = None


def fetch_certificate(host: str, port: int = HTTPS_PORT, timeout: float = TIMEOUT_SECONDS) -> dict:
    """Connect over TLS and return the server certificate. Verification is on."""
    context = ssl.create_default_context()  # checks the chain and the host name
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            return tls_sock.getpeercert()


def _issuer_name(cert: dict) -> str:
    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            if key == "organizationName":
                return value
    return "an unnamed issuer"


def _days_until_expiry(cert: dict, now: Optional[float] = None) -> int:
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    now = time.time() if now is None else now
    return int((expires - now) // SECONDS_PER_DAY)


def _classify_verify_error(message: str) -> TLSResult:
    """Only treat a failure as 'invalid' when the evidence is clear."""
    if "hostname" in message:
        return TLSResult("invalid", "The certificate was issued for a different host name.")
    if "expired" in message:
        return TLSResult("invalid", "The certificate has expired.")
    if "self-signed" in message or "self signed" in message:
        return TLSResult("invalid", "The certificate is self-signed, so no trusted authority issued it.")
    # Missing or unbuildable chain: this computer could not confirm the issuer.
    # It is not proof of a problem, so it is reported as unknown.
    return TLSResult(
        "unknown",
        "The certificate chain could not be checked on this computer, so the certificate could not be verified. This is not proof of a problem.",
    )


def check_tls(
    url: str,
    fetcher: Callable[[str], dict] = fetch_certificate,
    now: Optional[float] = None,
) -> TLSResult:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return TLSResult("not_applicable", "The site does not use HTTPS, so there is no certificate to check.")
    host = parsed.hostname
    if not host:
        return TLSResult("unknown", "No host name to check.")

    try:
        cert = fetcher(host)
    except ssl.SSLCertVerificationError as error:
        message = (getattr(error, "verify_message", None) or str(error)).lower()
        return _classify_verify_error(message)
    except (socket.timeout, TimeoutError):
        return TLSResult("unknown", "The server did not answer in time, so the certificate could not be checked.")
    except socket.gaierror:
        return TLSResult("unknown", "The host name could not be resolved, so the certificate could not be checked.")
    except OSError as error:
        return TLSResult("unknown", f"The connection failed ({error.__class__.__name__}), so the certificate could not be checked.")

    days = _days_until_expiry(cert, now)
    if days < 0:
        return TLSResult("invalid", "The certificate has expired.", days)
    return TLSResult(
        "valid",
        f"The certificate is valid, issued by {_issuer_name(cert)}, and expires in {days} days.",
        days,
    )