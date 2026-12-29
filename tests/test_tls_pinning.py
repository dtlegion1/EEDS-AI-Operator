from __future__ import annotations

import hashlib
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest

from eeds_gateway.config import ProxmoxConfig, TlsConfig
from eeds_gateway.connectors.base import ConnectorError
from eeds_gateway.connectors.proxmox import ProxmoxConnector
from eeds_gateway.tls import (
    fetch_peer_certificate,
    pinned_verify_for_fingerprint,
    ssl_context_for_pinned_leaf,
)


class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b'{"data":{"ok":true}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def _run_openssl(args: list[str]) -> None:
    subprocess.run(args, check=True, capture_output=True)


def _fingerprint_for_pem(pem_path: Path) -> tuple[str, str]:
    pem = pem_path.read_text(encoding="utf-8")
    der = ssl.PEM_cert_to_DER_cert(pem)
    return pem, hashlib.sha256(der).hexdigest()


def _generate_proxmox_like_leaf(tmp_path: Path) -> tuple[Path, Path, str, str]:
    """Create a CA-signed leaf with CA:FALSE, matching Proxmox node certificates."""
    ca_key = tmp_path / "ca.key"
    ca_cert = tmp_path / "ca.pem"
    leaf_key = tmp_path / "leaf.key"
    leaf_csr = tmp_path / "leaf.csr"
    leaf_cert = tmp_path / "leaf.pem"
    leaf_ext = tmp_path / "leaf.ext"
    _run_openssl(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=PVE Cluster CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ]
    )
    _run_openssl(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-nodes",
            "-subj",
            "/CN=eeds-server",
        ]
    )
    leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "subjectAltName=DNS:eeds-server,DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    _run_openssl(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(leaf_cert),
            "-days",
            "1",
            "-extfile",
            str(leaf_ext),
        ]
    )
    pem, fingerprint = _fingerprint_for_pem(leaf_cert)
    return leaf_cert, leaf_key, pem, fingerprint


def _generate_self_signed_leaf(tmp_path: Path) -> tuple[Path, Path, str, str]:
    key = tmp_path / "self.key"
    cert = tmp_path / "self.pem"
    _run_openssl(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ]
    )
    pem, fingerprint = _fingerprint_for_pem(cert)
    return cert, key, pem, fingerprint


def _start_https(cert: Path, key: Path) -> tuple[HTTPServer, threading.Thread, str, int]:
    server = HTTPServer(("127.0.0.1", 0), _OkHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, thread, host, port


@pytest.fixture
def https_proxmox_leaf(tmp_path: Path):
    cert, key, pem, fingerprint = _generate_proxmox_like_leaf(tmp_path)
    server, thread, host, port = _start_https(cert, key)
    yield {
        "host": host,
        "port": port,
        "pem": pem,
        "fingerprint": fingerprint,
        "url": f"https://{host}:{port}",
    }
    server.shutdown()
    thread.join(timeout=2)


@pytest.fixture
def https_self_signed_leaf(tmp_path: Path):
    cert, key, pem, fingerprint = _generate_self_signed_leaf(tmp_path)
    server, thread, host, port = _start_https(cert, key)
    yield {
        "host": host,
        "port": port,
        "pem": pem,
        "fingerprint": fingerprint,
        "url": f"https://{host}:{port}",
    }
    server.shutdown()
    thread.join(timeout=2)


def test_ca_signed_leaf_loaded_as_ca_fails_without_partial_chain(https_proxmox_leaf):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.load_verify_locations(cadata=https_proxmox_leaf["pem"])
    with pytest.raises(httpx.ConnectError):
        httpx.get(https_proxmox_leaf["url"] + "/", verify=context, timeout=5.0)


def test_pinned_leaf_context_accepts_proxmox_like_cert(https_proxmox_leaf):
    context = ssl_context_for_pinned_leaf(https_proxmox_leaf["pem"])
    assert context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN
    response = httpx.get(https_proxmox_leaf["url"] + "/", verify=context, timeout=5.0)
    assert response.status_code == 200


def test_pinned_leaf_context_accepts_self_signed_ca_false(https_self_signed_leaf):
    context = ssl_context_for_pinned_leaf(https_self_signed_leaf["pem"])
    response = httpx.get(https_self_signed_leaf["url"] + "/", verify=context, timeout=5.0)
    assert response.status_code == 200


def test_fingerprint_pinning_matches_and_rejects(https_proxmox_leaf):
    host = https_proxmox_leaf["host"]
    port = https_proxmox_leaf["port"]
    digest, _der = fetch_peer_certificate(host, port, timeout=5.0)
    assert digest == https_proxmox_leaf["fingerprint"]

    context = pinned_verify_for_fingerprint(
        host, port, https_proxmox_leaf["fingerprint"], timeout=5.0
    )
    response = httpx.get(https_proxmox_leaf["url"] + "/", verify=context, timeout=5.0)
    assert response.status_code == 200

    with pytest.raises(ssl.SSLCertVerificationError):
        pinned_verify_for_fingerprint(host, port, "00" * 32, timeout=5.0)


def test_proxmox_fingerprint_pinning_against_leaf_cert(https_proxmox_leaf, monkeypatch):
    monkeypatch.setenv("PROXMOX_TOKEN_ID", "eeds-operator@pve!gateway")
    monkeypatch.setenv("PROXMOX_TOKEN_SECRET", "test-secret-value")
    connector = ProxmoxConnector(
        ProxmoxConfig(
            enabled=True,
            url=https_proxmox_leaf["url"],
            tls=TlsConfig(fingerprint_sha256=https_proxmox_leaf["fingerprint"]),
            timeout_seconds=5.0,
        )
    )
    verify = connector._client_verify()
    response = httpx.get(https_proxmox_leaf["url"] + "/", verify=verify, timeout=5.0)
    assert response.status_code == 200

    bad = ProxmoxConnector(
        ProxmoxConfig(
            enabled=True,
            url=https_proxmox_leaf["url"],
            tls=TlsConfig(fingerprint_sha256="11" * 32),
            timeout_seconds=5.0,
        )
    )
    with pytest.raises(ConnectorError, match="fingerprint mismatch"):
        bad._client_verify()
