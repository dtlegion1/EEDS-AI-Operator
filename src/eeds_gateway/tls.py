"""TLS helpers for pinning self-signed leaf certificates."""

from __future__ import annotations

import hashlib
import ssl
from typing import Any


def normalize_fingerprint(value: str) -> str:
    return value.replace(":", "").replace(" ", "").lower()


def sha256_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def fetch_peer_certificate(host: str, port: int, timeout: float) -> tuple[str, bytes]:
    """Return (sha256 hex digest, DER bytes) of the peer leaf certificate."""
    context = ssl._create_unverified_context()
    with ssl.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True) or b""
    if not der:
        raise ssl.SSLError("peer did not present a certificate")
    return sha256_fingerprint(der), der


def ssl_context_for_pinned_leaf(pem: str) -> ssl.SSLContext:
    """Trust a pinned leaf certificate, including self-signed certs with CA:FALSE.

    OpenSSL rejects a CA:FALSE certificate as a trust anchor unless
    VERIFY_X509_PARTIAL_CHAIN is set. Proxmox VE ships such a leaf cert.
    Hostname checks stay off because fingerprint pinning is the identity check
    and Proxmox is usually reached by IP.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.load_verify_locations(cadata=pem)
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def pinned_verify_for_fingerprint(
    host: str,
    port: int,
    fingerprint_sha256: str,
    timeout: float,
) -> ssl.SSLContext:
    """Fetch the peer cert, require the configured SHA-256 fingerprint, trust that leaf."""
    digest, der = fetch_peer_certificate(host, port, timeout)
    expected = normalize_fingerprint(fingerprint_sha256)
    if digest != expected:
        raise ssl.SSLCertVerificationError("TLS fingerprint mismatch")
    pem = ssl.DER_cert_to_PEM_cert(der)
    return ssl_context_for_pinned_leaf(pem)


def client_verify_config(
    *,
    insecure: bool = False,
    ca_cert: str = "",
    fingerprint_sha256: str = "",
    host: str = "",
    port: int = 443,
    timeout: float = 15.0,
) -> Any:
    """Return an httpx/ssl verify value for optional TLS pinning."""
    if insecure:
        return False
    if ca_cert:
        return ca_cert
    if fingerprint_sha256:
        return pinned_verify_for_fingerprint(host, port, fingerprint_sha256, timeout)
    return True
