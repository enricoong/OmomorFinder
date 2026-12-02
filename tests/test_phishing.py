"""
Tests for the phishing-simulation subsystem.

They cover recipient parsing, scenario selection, segmentation, template
filling (preview vs. Gophish variables), the Gophish export and the
simulation-only guarantees (no sending, no password capture).
"""

from __future__ import annotations

import json

import pytest

from omomorfinder.phishing.campaign import CampaignError, build_campaign, fill
from omomorfinder.phishing.cli import _resolve_brand, _spoofs_from_scan
from omomorfinder.phishing.gophish import export_gophish
from omomorfinder.phishing.landing import build_awareness_landing
from omomorfinder.phishing.recipients import RecipientError, parse_recipients
from omomorfinder.phishing.scenarios import SCENARIOS_BY_ID, pick_scenario


def test_parse_recipients_plain_csv_and_dedup():
    """Plain e-mails, CSV rows and duplicates are handled together."""
    text = (
        "email,first_name,last_name,department,seniority\n"
        "mario.rossi@example.com,Mario,Rossi,finance,staff\n"
        "plain@example.com\n"
        "# a comment\n"
        "PLAIN@example.com\n"          # duplicate (case-insensitive)
    )
    people = parse_recipients(text)
    assert [p.email for p in people] == ["mario.rossi@example.com", "plain@example.com"]
    assert people[0].department == "finance"       # mapped audience tag
    assert people[1].first_name == "Plain"          # derived from the local part


def test_parse_recipients_empty_raises():
    """A list with no valid address is rejected."""
    with pytest.raises(RecipientError):
        parse_recipients("# nothing here\nnot-an-email\n")


def test_pick_scenario_matches_department():
    """A finance recipient gets a finance/HR-flavoured pretext, not a generic one."""
    people = parse_recipients("a@x.com,Anna,,finance,manager\n")
    scenario = pick_scenario(people, context="")
    assert "finance" in scenario.audiences


def test_fill_leaves_unknown_placeholders():
    """fill() keeps placeholders it was not given."""
    assert fill("{brand} {missing}", brand="Acme") == "Acme {missing}"


def test_build_campaign_segments_and_spoof_rotation():
    """Recipients split into one segment per department; spoof domains rotate."""
    people = parse_recipients(
        "a@x.com,Al,,finance,staff\nb@x.com,Bo,,it,staff\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com",
                          spoof_domains=["acme-login.com", "acme-secure.net"])
    assert len(camp.emails) == 2
    segs = {e.segment for e in camp.emails}
    assert segs == {"finance", "it"}
    # Each segment used a different lookalike domain.
    assert {e.spoof_domain for e in camp.emails} == {"acme-login.com", "acme-secure.net"}


def test_gophish_variables_and_preview():
    """The preview fills a real name; the Gophish body keeps template variables."""
    people = parse_recipients("mario@acme.com,Mario,Rossi,it,staff\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com",
                          spoof_domains=["acme-1ogin.com"], scenario_id="it-mfa")
    email = camp.emails[0]
    assert "Mario" in email.body_text
    assert "{{.FirstName}}" in email.gophish_html
    assert "{{.URL}}" in email.gophish_html
    assert "acme-1ogin.com" in email.landing_url


def test_no_send_and_no_password_capture(tmp_path):
    """The export never enables password capture and writes a disclaimer."""
    people = parse_recipients("mario@acme.com,Mario,,,\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com")
    files = export_gophish(camp, people, tmp_path)
    page = json.loads((tmp_path / "landing_page.json").read_text(encoding="utf-8"))
    assert page["capture_credentials"] is False
    assert page["capture_passwords"] is False
    readme = (tmp_path / "README.txt").read_text(encoding="utf-8")
    assert "never sends e-mail" in readme
    assert any(p.endswith("campaigns.json") for p in files)


def test_spoofs_from_scan_prefers_threats():
    """Registered threats are chosen before unregistered lookalikes."""
    scan = {
        "target": {"domain": "acme.com", "name": "Acme"},
        "candidates": [
            {"domain": "acme.shop", "category": "AVAILABLE", "score": 0, "homograph": True},
            {"domain": "acme-login.com", "category": "MALICIOUS", "score": 88},
            {"domain": "acrne.com", "category": "SUSPICIOUS", "score": 60},
        ],
    }
    assert _spoofs_from_scan(scan)[:2] == ["acme-login.com", "acrne.com"]
    brand, domain = _resolve_brand(type("A", (), {"brand": None, "brand_domain": None})(), scan)
    assert (brand, domain) == ("Acme", "acme.com")


def test_landing_escapes_html():
    """Dynamic text is HTML-escaped on the landing page."""
    html = build_awareness_landing("A<script>", "a.com", ["flag <b>x</b>"], ["do & learn"])
    assert "<script>" not in html.split("<title>", 1)[1]
    assert "flag &lt;b&gt;x&lt;/b&gt;" in html


def test_unknown_scenario_raises():
    """A forced scenario id that does not exist is reported clearly."""
    people = parse_recipients("a@x.com\n")
    with pytest.raises(CampaignError):
        build_campaign(people, brand="A", brand_domain="a.com", scenario_id="nope")
    assert "it-mfa" in SCENARIOS_BY_ID
