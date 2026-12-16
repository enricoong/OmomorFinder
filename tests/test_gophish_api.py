"""
Tests for the Gophish REST client.

A tiny in-memory fake Gophish (served through httpx.MockTransport) lets us test
the client's list/create/find/delete/upsert behaviour and its error handling
without a running server and without sending anything. They also pin down the
safety guarantee: the client cannot touch campaigns, and --push never creates
one.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest

from omomorfinder.phishing.gophish_api import GophishClient, GophishError

_ID = re.compile(r"/api/(\w+)/(\d+)$")


class _FakeGophish:
    """In-memory Gophish: stores objects per collection with auto ids."""

    def __init__(self) -> None:
        self.store: dict[str, list[dict]] = {}
        self.calls: list[tuple[str, str]] = []
        self._next = 1

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Route a request to the matching collection operation."""
        self.calls.append((request.method, request.url.path))
        path = request.url.path
        hit = _ID.search(path)
        if request.method == "DELETE" and hit:
            kind, oid = hit.group(1), int(hit.group(2))
            self.store[kind] = [o for o in self.store.get(kind, []) if o["id"] != oid]
            return httpx.Response(200, json={"success": True})
        kind = path.strip("/").split("/")[-1]
        if request.method == "GET":
            return httpx.Response(200, json=self.store.get(kind, []))
        if request.method == "POST":
            obj = json.loads(request.content)
            obj["id"] = self._next
            self._next += 1
            self.store.setdefault(kind, []).append(obj)
            return httpx.Response(201, json=obj)
        return httpx.Response(404)


def _client(handler) -> GophishClient:
    """Build a GophishClient backed by a MockTransport handler."""
    http = httpx.Client(base_url="https://gophish.test", transport=httpx.MockTransport(handler))
    return GophishClient(client=http)


def test_create_list_find_delete():
    """Basic CRUD round-trips through the client."""
    fake = _FakeGophish()
    client = _client(fake.handler)
    created = client.create("templates", {"name": "T1", "subject": "s"})
    assert created["id"] == 1
    assert client.find("templates", "T1")["id"] == 1
    client.delete("templates", 1)
    assert client.find("templates", "T1") is None


def test_upsert_replaces_same_name():
    """upsert() deletes an existing object before recreating it."""
    fake = _FakeGophish()
    client = _client(fake.handler)
    client.create("pages", {"name": "P", "html": "v1"})
    client.upsert("pages", {"name": "P", "html": "v2"})
    pages = client.list("pages")
    assert len(pages) == 1 and pages[0]["html"] == "v2"
    assert ("DELETE", "/api/pages/1") in fake.calls


def test_ping_rejects_bad_key():
    """A 401 is turned into a clear GophishError about the API key."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="unauthorized")

    with pytest.raises(GophishError, match="API key"):
        _client(handler).ping()


def test_network_error_is_wrapped():
    """A transport failure is reported as an unreachable-Gophish error."""
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(GophishError, match="cannot reach Gophish"):
        _client(handler).ping()


def test_http_error_includes_status():
    """A 4xx/5xx other than 401 surfaces its status code."""
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    with pytest.raises(GophishError, match="HTTP 500"):
        _client(handler).create("groups", {"name": "g"})


def _push_args(**over):
    """Build an argparse.Namespace for _push_to_gophish with sane defaults."""
    from argparse import Namespace

    base = dict(push=True, create_campaign=False, phish_url=None,
                gophish_url=None, verify_tls=False)
    base.update(over)
    return Namespace(**base)


def _run_push(monkeypatch, args, people=None):
    """Run _push_to_gophish against a fake Gophish; return (fake, client, rc)."""
    import io

    from rich.console import Console

    from omomorfinder.phishing import cli
    from omomorfinder.phishing.campaign import build_campaign
    from omomorfinder.phishing.recipients import parse_recipients

    people = people or parse_recipients("a@x.com,Al,,finance,\nb@x.com,Bo,,it,\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com", spoof_domains=["acme-1.com"])
    fake = _FakeGophish()
    client = _client(fake.handler)
    monkeypatch.setattr(cli, "_connect", lambda a: client)
    rc = cli._push_to_gophish(args, camp, people, Console(file=io.StringIO()))
    return fake, client, rc


def test_push_flow_stages_but_never_sends(monkeypatch):
    """Plain --push creates page/templates/groups; no campaign, no profile."""
    fake, client, rc = _run_push(monkeypatch, _push_args())
    assert rc == 0
    assert len(client.list("pages")) == 1
    assert len(client.list("templates")) == 2
    assert len(client.list("groups")) == 2
    assert not fake.store.get("campaigns")   # no campaign created
    assert not fake.store.get("smtp")        # no sending profile created
    assert not any(m == "POST" and "campaigns" in p for m, p in fake.calls)


def test_create_campaign_uses_non_delivering_profile(monkeypatch):
    """--create-campaign makes a campaign bound to a dead (no-send) SMTP profile."""
    from omomorfinder.phishing.gophish import NO_SEND_SMTP

    fake, client, rc = _run_push(
        monkeypatch, _push_args(create_campaign=True, phish_url="http://lab.test"))
    assert rc == 0
    # A non-delivering sending profile was created (dead local SMTP host).
    smtp = client.list("smtp")
    assert len(smtp) == 1 and smtp[0]["host"] == "127.0.0.1:1"
    assert smtp[0]["name"] == NO_SEND_SMTP
    # One campaign per segment, each bound to that profile and the phishing URL.
    campaigns = client.list("campaigns")
    assert len(campaigns) == 2
    assert all(c["smtp"]["name"] == NO_SEND_SMTP for c in campaigns)
    assert all(c["url"] == "http://lab.test" for c in campaigns)
    # launch_date must be omitted (an empty string makes Gophish return HTTP 400).
    assert all("launch_date" not in c for c in campaigns)
