"""
Minimal client for the Gophish REST API.

Gophish (https://getgophish.com) exposes an admin API, by default on
``https://localhost:3333`` with a self-signed certificate. This client pushes
the objects built in `gophish.py` - landing page, e-mail templates and target
groups - so a campaign can be *staged* in Gophish and reviewed/screenshotted.

SAFETY MODEL - this tool never delivers e-mail. It stages templates, the
landing page and target groups, and it can also create a campaign so the
landing page is actually served and clicks are tracked for realistic testing -
but only paired with a *non-delivering* sending profile (a dead local SMTP host
on port 1). Gophish accepts the campaign and serves the landing page while every
send attempt fails at once, so nothing can reach a real inbox.

Authentication uses the API key from the Gophish *Account Settings* page, sent
as ``Authorization: Bearer <key>``. Because the admin certificate is usually
self-signed, TLS verification defaults to off; turn it on with `verify=True`
once you have a trusted certificate.

This module imports httpx, so it is imported lazily by the CLI (only when you
actually talk to Gophish), keeping offline campaign generation dependency-free.
"""

from __future__ import annotations

from typing import Any

import httpx

# Gophish REST collections this client uses. A campaign is only ever created
# together with a non-delivering sending profile (see gophish.null_sending_profile),
# so nothing can be delivered.
_PATHS: dict[str, str] = {
    "templates": "/api/templates/",
    "pages": "/api/pages/",
    "groups": "/api/groups/",
    "smtp": "/api/smtp/",
    "campaigns": "/api/campaigns/",
}

DEFAULT_URL = "https://localhost:3333"


class GophishError(RuntimeError):
    """Raised when Gophish cannot be reached or returns an error."""


class GophishClient:
    """
    Thin wrapper over the Gophish admin API (staging only, never launches).

    Args (constructor):
        base_url (str): Admin server URL (e.g. "https://localhost:3333").
        api_key (str): API key from Gophish Account Settings.
        verify (bool): Verify TLS (default False: admin cert is self-signed).
        timeout (float): Per-request timeout in seconds.
        client (httpx.Client | None): Injected client (used by tests); when
            given, `base_url`/`verify`/`timeout` and auth headers are assumed to
            be configured on it already and it is not closed by this wrapper.
    """

    def __init__(self, base_url: str = DEFAULT_URL, api_key: str = "", *,
                 verify: bool = False, timeout: float = 15.0,
                 client: httpx.Client | None = None) -> None:
        """
        Build the HTTP client (or adopt an injected one).

        Args:
            base_url (str): Admin server URL.
            api_key (str): API key.
            verify (bool): Verify TLS.
            timeout (float): Request timeout.
            client (httpx.Client | None): Injected client for tests.
        Returns:
            None
        """
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._owns = client is None
        self._client = client or httpx.Client(
            base_url=self.base_url, verify=verify, timeout=timeout,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        )

    def __enter__(self) -> GophishClient:
        """Return self for use as a context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the owned HTTP client on exit."""
        self.close()

    def close(self) -> None:
        """
        Close the HTTP client if this wrapper created it.

        Returns:
            None
        """
        if self._owns:
            self._client.close()

    def _call(self, method: str, path: str, payload: dict | None = None) -> Any:
        """
        Perform one API request and return the parsed JSON.

        Args:
            method (str): HTTP method.
            path (str): API path (e.g. "/api/templates/").
            payload (dict | None): JSON body for POST.
        Returns:
            Any: Parsed JSON (dict/list), or None on an empty body.
        Raises:
            GophishError: On a network failure or a non-2xx response.
        """
        try:
            resp = self._client.request(method, path, json=payload)
        except httpx.HTTPError as exc:
            raise GophishError(f"cannot reach Gophish at {self.base_url} ({exc}). "
                               "Is it running and is the URL right?") from exc
        if resp.status_code == 401:
            raise GophishError("Gophish rejected the API key (401). Check GOPHISH_API_KEY "
                               "against Account Settings in the Gophish UI.")
        if resp.status_code >= 400:
            raise GophishError(f"Gophish {method} {path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else None

    def ping(self) -> None:
        """
        Validate connectivity and the API key (lists templates).

        Returns:
            None
        Raises:
            GophishError: When Gophish is unreachable or the key is invalid.
        """
        self._call("GET", _PATHS["templates"])

    def list(self, kind: str) -> list[dict]:
        """
        List all objects of a collection.

        Args:
            kind (str): One of templates/pages/groups/smtp.
        Returns:
            list[dict]: The objects (empty list when none).
        """
        data = self._call("GET", _PATHS[kind])
        return data if isinstance(data, list) else []

    def find(self, kind: str, name: str) -> dict | None:
        """
        Find an object by its (unique) name.

        Args:
            kind (str): Collection name.
            name (str): Object name.
        Returns:
            dict | None: The matching object, or None.
        """
        return next((o for o in self.list(kind) if o.get("name") == name), None)

    def create(self, kind: str, payload: dict) -> dict:
        """
        Create one object.

        Args:
            kind (str): Collection name (templates/pages/groups/smtp/campaigns).
                A campaign is only created with a non-delivering sending profile.
            payload (dict): Object to create.
        Returns:
            dict: The created object (with its new id).
        """
        return self._call("POST", _PATHS[kind], payload) or {}

    def delete(self, kind: str, object_id: int) -> None:
        """
        Delete one object by id.

        Args:
            kind (str): Collection name.
            object_id (int): Object id.
        Returns:
            None
        """
        self._call("DELETE", f"{_PATHS[kind]}{object_id}")

    def upsert(self, kind: str, payload: dict) -> dict:
        """
        Create an object, replacing any existing one with the same name.

        Gophish object names are unique, so re-running a push would otherwise
        fail; this deletes the previous object first.

        Args:
            kind (str): Collection name (templates/pages/groups).
            payload (dict): Object to create.
        Returns:
            dict: The created object.
        """
        existing = self.find(kind, payload["name"])
        if existing and "id" in existing:
            self.delete(kind, existing["id"])
        return self.create(kind, payload)
