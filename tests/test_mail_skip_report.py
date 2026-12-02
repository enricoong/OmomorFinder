"""
Tests for the mail posture (SPF/DMARC), --skip, multi-target input, the
shared recommendations and the Markdown report.
"""

import argparse
from pathlib import Path

import pytest

from omomorfinder.advice import build_recommendations
from omomorfinder.cli import collect_targets, parse_skip
from omomorfinder.mailsec import describe, dmarc_policy, mail_locked, spf_allows_sending
from omomorfinder.models import Candidate, DnsInfo, PageInfo, TargetProfile, utcnow
from omomorfinder.pipeline import ScanResult
from omomorfinder.report import export
from omomorfinder.report_md import md, render_markdown
from omomorfinder.scoring import Scorer


def make_target() -> TargetProfile:
    """
    Target "brandco.com" with SPF and an enforcing DMARC policy.

    Returns:
        TargetProfile: Target profile.
    """
    t = TargetProfile(input="brandco.com", domain="brandco.com", ascii="brandco.com", name="brandco", suffix="com")
    t.dns = DnsInfo(status="registered", ns=["a.ns.example"], spf="v=spf1 include:_spf.example -all",
                    dmarc="v=DMARC1; p=reject")
    t.page = PageInfo(reachable=True)
    return t


def lookalike(domain: str, **dns_kw) -> Candidate:
    """
    Registered lookalike with a configurable DNS footprint.

    Args:
        domain (str): ASCII domain.
        **dns_kw: DnsInfo fields.
    Returns:
        Candidate: The candidate.
    """
    name, suffix = domain.split(".", 1)
    c = Candidate(domain=domain, ascii=domain, name=name, suffix=suffix, fuzzers={"typo"}, lexical=0.9)
    c.dns = DnsInfo(status="registered", a=["203.0.113.5"], **dns_kw)
    return c


@pytest.mark.parametrize("spf, expected", [
    (None, None),
    ("v=spf1 -all", False),
    ("v=spf1 ~all", False),
    ("v=spf1 include:_spf.google.com ~all", True),
    ("v=spf1 ip4:203.0.113.0/24 -all", True),
    ("v=spf1 mx -all", True),
    ("v=spf1 a:mail.example.com -all", True),
    ("v=spf1 redirect=_spf.example.com", True),
    ("v=spf1 +all", True),
])
def test_spf_allows_sending(spf, expected) -> None:
    """
    Sender-authorising SPF terms are recognised; null policies are not.

    Args:
        spf: SPF record.
        expected: Expected result.
    Returns:
        None
    """
    assert spf_allows_sending(spf) is expected


def test_dmarc_policy_and_locked_domain() -> None:
    """
    DMARC policies are parsed and a fully locked domain is detected.

    Returns:
        None
    """
    assert dmarc_policy("v=DMARC1; p=reject; rua=mailto:x@example.com") == "reject"
    assert dmarc_policy("v=DMARC1;p=Quarantine") == "quarantine"
    assert dmarc_policy("v=DMARC1; sp=reject") is None
    assert dmarc_policy(None) is None
    locked = DnsInfo(spf="v=spf1 -all", dmarc="v=DMARC1; p=reject")
    assert mail_locked(locked)
    assert not mail_locked(DnsInfo(mx=["mx.example"], spf="v=spf1 -all", dmarc="v=DMARC1; p=reject"))
    assert describe(locked) == "sending forbidden (SPF -all), DMARC p=reject"
    assert describe(DnsInfo()) == "no SPF, no DMARC"


def test_mail_posture_scoring() -> None:
    """
    A lookalike ready to send mail scores more; a locked one scores less.

    Returns:
        None
    """
    scorer = Scorer(make_target())
    plain, sender, locked = (lookalike("brandc0.com"),
                             lookalike("brandco.net", spf="v=spf1 include:spf.mailer.example ~all",
                                       dmarc="v=DMARC1; p=reject"),
                             lookalike("brandco.org", spf="v=spf1 -all", dmarc="v=DMARC1; p=reject"))
    for c in (plain, sender, locked):
        scorer.score(c)
    labels = {c.ascii: [i.label for i in c.breakdown] for c in (sender, locked)}
    assert any("SPF authorises" in lbl for lbl in labels["brandco.net"])
    assert any("DMARC published" in lbl for lbl in labels["brandco.net"])
    assert any("mail locked down" in lbl for lbl in labels["brandco.org"])
    assert sender.score > plain.score > locked.score


def test_parse_skip() -> None:
    """
    --skip accepts service names and aliases and rejects unknown ones.

    Returns:
        None
    """
    assert parse_skip("vt, AbuseIPDB,crt.sh") == {"vt", "abuseipdb", "ct"}
    assert parse_skip("virustotal") == {"vt"}
    assert parse_skip(None) == set()
    with pytest.raises(SystemExit):
        parse_skip("vt,shodan")


def test_collect_targets(tmp_path) -> None:
    """
    Targets come from the command line and --file, without duplicates;
    a file with invalid lines is rejected as a whole.

    Args:
        tmp_path: pytest temporary directory.
    Returns:
        None
    """
    good = tmp_path / "targets.txt"
    good.write_text("# brands\nbrandco.it\n\nBrandco.de  # Germany\nbrandco.com\n", encoding="utf-8")
    args = argparse.Namespace(target=["brandco.com"], file=str(good))
    assert collect_targets(args) == ["brandco.com", "brandco.it", "brandco.de"]
    bad = tmp_path / "bad.txt"
    bad.write_text("brandco.it\nhttps://brandco.fr/\n", encoding="utf-8")
    with pytest.raises(SystemExit) as err:
        collect_targets(argparse.Namespace(target=[], file=str(bad)))
    assert "line 2" in str(err.value)


def make_result() -> ScanResult:
    """
    Small scored result with a threat, a brand-owned domain and a free one.

    Returns:
        ScanResult: The result.
    """
    t = make_target()
    t.page.alternate_hosts = ["brandco.it"]
    threat = lookalike("brandc0.com", mx=["mx.brandc0.com"])
    threat.page = PageInfo(reachable=True, has_password=True, brand_mentions=2,
                           title="Login | [click](http://evil.example) <script>alert(1)</script>")
    sender = lookalike("brandco.net", spf="v=spf1 include:spf.mailer.example ~all")
    owned = lookalike("brandco.it")
    owned.page = PageInfo(reachable=True, has_login_form=True, brand_mentions=3)
    free = Candidate(domain="brаndco.com", ascii="xn--brndco-4ve.com", name="brаndco", suffix="com",
                     fuzzers={"homoglyph"}, lexical=1.0, homograph=True)
    free.dns = DnsInfo(status="unregistered")
    scorer = Scorer(t)
    cands = [threat, sender, owned, free]
    for c in cands:
        scorer.score(c)
    cands.sort(key=lambda c: -c.score)
    return ScanResult(target=t, candidates=cands, generated=3, discovered=1, started=utcnow(), duration=4.2,
                      services={"VirusTotal": "off: skipped (--skip vt)"}, settings={"profile": "standard"})


def test_recommendations_include_spf_senders() -> None:
    """
    Mail-capable lookalikes include SPF senders without MX; owned ones are excluded.

    Returns:
        None
    """
    recs = {r.text.split(" (")[0]: r for r in build_recommendations(make_result())}
    mail = next(r for key, r in recs.items() if key.startswith("Add mail-capable"))
    assert set(mail.items) == {"brandc0.com", "brandco.net"}
    assert "brandco.it" not in mail.items


def test_markdown_report(tmp_path) -> None:
    """
    The report has every section, escapes attacker-controlled text and is
    written by the exporter with the "md" format.

    Args:
        tmp_path: pytest temporary directory.
    Returns:
        None
    """
    result = make_result()
    text = render_markdown(result)
    for heading in ("# OmomorFinder report: brandco.com", "## Summary", "## Threats", "## Details",
                    "## Brand-owned domains (1)", "## Unregistered lookalikes (1)", "## Recommendations"):
        assert heading in text
    assert "listed by brandco.com" in text
    assert "<script>" not in text and "](http" not in text
    assert md("a|b") == "a\\|b"
    assert "off: skipped \\(--skip vt\\)" in text
    written = export(result, tmp_path, {"md"})
    assert len(written) == 1 and written[0].endswith(".md")
    saved = Path(written[0]).read_text(encoding="utf-8")
    body = lambda doc: doc.rsplit("---", 1)[0]  # noqa: E731 - the footer carries the generation time
    assert body(saved) == body(text)
