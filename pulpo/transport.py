"""Explicit outbound HTTPS trust policy for offboard/provider transports."""

from __future__ import annotations

import os
from pathlib import Path
import ssl
from urllib.error import URLError
from urllib.request import (
    BaseHandler,
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPSHandler,
    HTTPRedirectHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    UnknownHandler,
)


class TransportConfigurationError(RuntimeError):
    """The process has not supplied an explicit safe transport configuration."""


_AMBIENT_CA_VARS = (
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
)
_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
_TLS_SECRET_VARS = ("SSLKEYLOGFILE",)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpsOnlyHandler(BaseHandler):
    """Refuse every non-HTTPS scheme before any handler can open it.

    ``build_opener`` silently adds HTTP/FTP/File/Data handlers, which would
    let a "secure" opener read local files or speak cleartext. This opener
    is assembled by hand so those handlers never exist, and this guard
    names the refusal instead of falling through to an unknown-scheme error.
    """

    handler_order = 50

    def default_open(self, req):
        if req.type != "https":
            raise URLError("https_required")
        return None


def _ssl_context() -> ssl.SSLContext:
    if any(os.environ.get(name) for name in _TLS_SECRET_VARS):
        raise TransportConfigurationError("tls_key_logging_not_permitted")
    configured = os.environ.get("PULPO_CA_BUNDLE")
    ambient = {name: os.environ.get(name) for name in _AMBIENT_CA_VARS if os.environ.get(name)}
    if ambient and not configured:
        raise TransportConfigurationError("ambient_ca_configuration_requires_pulpo_ca_bundle")
    if configured:
        bundle = Path(configured).expanduser()
        if not bundle.is_absolute() or not bundle.is_file():
            raise TransportConfigurationError("pulpo_ca_bundle_must_be_an_existing_absolute_file")
        if any(value != configured for value in ambient.values()):
            raise TransportConfigurationError("ambient_ca_configuration_conflicts_with_pulpo_ca_bundle")
        return ssl.create_default_context(cafile=str(bundle))
    return ssl.create_default_context()


def build_secure_opener():
    """Build an HTTPS-only opener ignoring ambient proxies and redirects."""

    opener = OpenerDirector()
    for handler in (
        HttpsOnlyHandler(),
        ProxyHandler({}),
        NoRedirect(),
        HTTPSHandler(context=_ssl_context()),
        HTTPErrorProcessor(),
        HTTPDefaultErrorHandler(),
        UnknownHandler(),
    ):
        opener.add_handler(handler)
    return opener


def secure_urlopen(request: Request, *, timeout: float):
    return build_secure_opener().open(request, timeout=timeout)


def sanitized_transport_environment(
    environment: dict[str, str],
    *,
    ca_bundle: str | None = None,
) -> dict[str, str]:
    """Remove ambient proxy/CA controls and restore only explicit CA policy."""

    runtime = dict(environment)
    for name in (*_PROXY_VARS, *_AMBIENT_CA_VARS, *_TLS_SECRET_VARS):
        runtime.pop(name, None)
    if ca_bundle is not None:
        bundle = Path(ca_bundle).expanduser()
        if not bundle.is_absolute() or not bundle.is_file():
            raise TransportConfigurationError("pulpo_ca_bundle_must_be_an_existing_absolute_file")
        runtime["PULPO_CA_BUNDLE"] = str(bundle)
    else:
        runtime.pop("PULPO_CA_BUNDLE", None)
    return runtime
