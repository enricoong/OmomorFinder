"""
TLS certificate inspection (ownership evidence).

A certificate validated by a public CA is a statement made by the CA, not
by the site: a lookalike cannot obtain one that lists the target's domain
among its names, nor an OV/EV certificate in the name of the target's
company. Comparing certificates is therefore a reliable way to recognise
sites that belong to the brand (country sites, campaign sites).

Only the handshake is performed (no HTTP request) and the result is cached.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from typing import Any

from . import activity
from .cache import Cache

log = logging.getLogger(__name__)

CERT_TTL = 86400  # certificates change rarely: one day


def parse_peercert(cert: dict[str, Any]) -> tuple[str | None, list[str]]:
    """
    Extract the organisation and the DNS names of a decoded certificate.

    Args:
        cert (dict[str, Any]): `SSLSocket.getpeercert()` result.
    Returns:
        tuple[str | None, list[str]]: (O= value or None, lower-case SAN DNS names).
    """
    org = None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "organizationName":
                org = str(value).strip() or None
    names = [str(v).lower().rstrip(".") for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return org, list(dict.fromkeys(names))


def name_covers(pattern: str, host: str) -> bool:
    """
    Whether a certificate name covers a host (exact or one-label wildcard).

    Args:
        pattern (str): SAN entry, e.g. "*.example.com".
        host (str): Hostname, e.g. "www.example.com".
    Returns:
        bool: True when the certificate is valid for the host.
    """
    if pattern.startswith("*."):
        rest = pattern[2:]
        return host.endswith("." + rest) and host.count(".") == rest.count(".") + 1
    return pattern == host


class CertInspector:
    """
    Reads (and caches) the verified TLS certificate of a host.

    Args (constructor):
        cache (Cache): Persistent cache.
        timeout (float): Connect + handshake timeout in seconds.
        enabled (bool): False when traffic must go through a proxy (a
            direct connection would bypass it and reveal the real IP).
    """

    def __init__(self, cache: Cache, timeout: float = 8.0, enabled: bool = True) -> None:
        """
        Store configuration.

        Args:
            cache (Cache): Persistent cache.
            timeout (float): Seconds allowed for connect + handshake.
            enabled (bool): Whether handshakes may be performed.
        Returns:
            None
        """
        self.cache = cache
        self.timeout = timeout
        self.enabled = enabled
        self._ctx = ssl.create_default_context()

    async def inspect(self, host: str) -> tuple[str | None, list[str]]:
        """
        Organisation and SAN names of the host's certificate.

        Only certificates that verify against the system trust store are
        returned: an invalid certificate proves nothing about ownership.

        Args:
            host (str): Hostname (ASCII).
        Returns:
            tuple[str | None, list[str]]: (organisation, names); (None, [])
            when unavailable, invalid or disabled.
        """
        if not self.enabled or not host:
            return None, []
        cached = self.cache.get_json("tls", host)
        if cached is not None:
            return cached.get("org"), list(cached.get("names", []))
        activity.emit("http", f"openssl s_client -connect {host}:443 -servername {host} -verify_return_error")
        org, names = None, []
        writer = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, 443, ssl=self._ctx, server_hostname=host), self.timeout)
            cert = writer.get_extra_info("peercert") or {}
            org, names = parse_peercert(cert)
        except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
            log.debug("certificate of %s unavailable: %s", host, exc)
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), 2)
                except (OSError, ssl.SSLError, TimeoutError):
                    pass
        # failures (often transient) are remembered for one hour only
        self.cache.set_json("tls", host, {"org": org, "names": names}, CERT_TTL if names else 3600)
        return org, names
