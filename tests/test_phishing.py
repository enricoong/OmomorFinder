"""
Tests for the phishing-simulation subsystem.

They cover recipient parsing, scenario selection, segmentation, template
filling (preview vs. Gophish variables), the landing-page styles, the Gophish
export and the simulation-only guarantees (no sending, no launch, no capture).
"""

from __future__ import annotations

import json

import pytest

from omomorfinder.phishing.campaign import CampaignError, build_campaign, fill
from omomorfinder.phishing.cli import _load_scan, _resolve_brand, _spoofs_from_scan
from omomorfinder.phishing.gophish import export_gophish, page_payload
from omomorfinder.phishing.landing import build_awareness_landing, build_login_landing
from omomorfinder.phishing.recipients import RecipientError, parse_recipients, sample_recipients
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


def test_sample_recipients_are_fake_and_segmented():
    """The fallback group is on example.com and spans several departments."""
    people = sample_recipients()
    assert len(people) >= 3
    assert all(p.email.endswith("@example.com") for p in people)
    assert {p.department for p in people} >= {"finance", "it", "hr"}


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


def test_default_landing_is_login_with_password_field():
    """The default landing is a realistic login page with a password input."""
    people = parse_recipients("mario@acme.com,Mario,,,\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com")
    assert camp.landing_source == "login"
    assert 'type="password"' in camp.landing_html
    assert "Accedi" in camp.landing_html


def test_awareness_landing_style():
    """--landing-style awareness yields the educational debrief page."""
    people = parse_recipients("mario@acme.com,Mario,,,\n")
    camp = build_campaign(people, brand="Acme", brand_domain="acme.com",
                          landing_style="awareness")
    assert camp.landing_source == "awareness"
    assert "Simulazione di phishing" in camp.landing_html
    assert 'type="password"' not in camp.landing_html


def test_capture_defaults_and_flags(tmp_path):
    """Default captures credentials but not passwords; flags toggle each."""
    people = parse_recipients("mario@acme.com,Mario,,,\n")

    default = build_campaign(people, brand="Acme", brand_domain="acme.com")
    assert default.capture_credentials is True
    assert default.capture_passwords is False
    assert page_payload(default)["capture_credentials"] is True
    assert page_payload(default)["capture_passwords"] is False

    with_pw = build_campaign(people, brand="Acme", brand_domain="acme.com", capture_passwords=True)
    assert with_pw.capture_passwords is True

    # passwords require credentials: --no-capture forces everything off
    off = build_campaign(people, brand="Acme", brand_domain="acme.com",
                         capture_credentials=False, capture_passwords=True)
    assert off.capture_credentials is False
    assert off.capture_passwords is False

    files = export_gophish(default, people, tmp_path)
    readme = (tmp_path / "README.txt").read_text(encoding="utf-8")
    assert "no e-mail is ever delivered" in readme.lower()
    # campaign.json is documentation of the intended campaign.
    assert any(p.endswith("campaign.json") for p in files)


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


def test_from_scan_accepts_directory_and_dotted_glob(tmp_path):
    """--from-scan resolves a directory (newest) and a dotted glob (underscore fallback)."""
    scan = {"target": {"domain": "acme.it", "name": "Acme"}, "candidates": []}
    (tmp_path / "acme_it-20260101-000000.json").write_text(json.dumps(scan), encoding="utf-8")
    # a directory -> the newest scan JSON in it
    assert _load_scan(tmp_path)["target"]["domain"] == "acme.it"
    # a glob with the dotted domain -> resolved via the dot->underscore fallback
    assert _load_scan(tmp_path / "acme.it-*.json")["target"]["domain"] == "acme.it"


def test_landings_escape_html():
    """Dynamic text is HTML-escaped on both landing pages."""
    aware = build_awareness_landing("A<script>", "a.com", ["flag <b>x</b>"], ["do & learn"])
    assert "<script>" not in aware.split("<title>", 1)[1]
    assert "flag &lt;b&gt;x&lt;/b&gt;" in aware
    login = build_login_landing("A<script>", "a<b>.com")
    assert "<script>" not in login.split("<title>", 1)[1]


def test_unknown_scenario_raises():
    """A forced scenario id that does not exist is reported clearly."""
    people = parse_recipients("a@x.com\n")
    with pytest.raises(CampaignError):
        build_campaign(people, brand="A", brand_domain="a.com", scenario_id="nope")
    assert "it-mfa" in SCENARIOS_BY_ID
