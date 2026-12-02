"""
Unit tests for the ownership checker (proof vs hints), the signal
functions of the scorer and the shared observed facts.
"""

from omomorfinder.models import (
    AbuseInfo, Candidate, DnsInfo, PageInfo, RegistrationInfo, SubdomainInfo, TargetProfile,
)
from omomorfinder.observed import candidate_facts, human_age
from omomorfinder.ownership import OwnershipChecker, normalise_org
from omomorfinder.scoring import SIGNALS, hosting_signals, lexical_signals, registration_signals


def make_target() -> TargetProfile:
    """
    Target "brandco.com" with a registrant, a homepage link and a certificate.

    Returns:
        TargetProfile: Target profile.
    """
    t = TargetProfile(input="brandco.com", domain="brandco.com", ascii="brandco.com", name="brandco", suffix="com")
    t.dns = DnsInfo(status="registered", ns=["ns1.privatedns.example", "ns2.privatedns.example"])
    t.registration = RegistrationInfo(registered=True, registrant_org="Brandco S.p.A.",
                                      registrar="MarkMonitor Inc.")
    t.page = PageInfo(reachable=True, linked_hosts=["brandco.se"], cert_org="Brandco SpA",
                      cert_names=["brandco.com", "*.brandco.com"])
    return t


def make_candidate(domain: str = "brandc0.com") -> Candidate:
    """
    Registered candidate with an empty footprint.

    Args:
        domain (str): ASCII domain.
    Returns:
        Candidate: The candidate.
    """
    name, suffix = domain.split(".", 1)
    c = Candidate(domain=domain, ascii=domain, name=name, suffix=suffix, lexical=0.9)
    c.dns = DnsInfo(status="registered")
    return c


def test_normalise_org() -> None:
    """
    Corporate suffixes and punctuation do not prevent a match.

    Returns:
        None
    """
    assert normalise_org("Brandco S.p.A.") == normalise_org("BRANDCO SPA") == "brandco"
    assert normalise_org(None) == ""


def test_proof_and_hints_are_separated() -> None:
    """
    Homepage links are proof; same registrant, private NS and a
    brand-protection registrar are only hints.

    Returns:
        None
    """
    checker = OwnershipChecker(make_target())
    linked = make_candidate("brandco.se")
    ev = checker.evidence(linked)
    assert ev.proof == ["linked from the homepage of brandco.com"] and not ev.hints
    lookalike = make_candidate()
    lookalike.registration = RegistrationInfo(registered=True, registrant_org="BRANDCO SPA",
                                              registrar="MarkMonitor Inc.")
    lookalike.dns.ns = ["ns1.privatedns.example", "ns2.privatedns.example"]
    ev = checker.evidence(lookalike)
    assert not ev.proof
    assert ev.hints == ["same registrant (BRANDCO SPA)", "identical private name servers",
                        "same brand-protection registrar (MarkMonitor Inc.)"]
    assert bool(ev) and ev.reasons == ev.hints
    assert not checker.evidence(make_candidate("other.com"))


def test_signal_functions_are_independent() -> None:
    """
    Signal functions can be tested one by one and share one signature.

    Returns:
        None
    """
    t, c = make_target(), make_candidate()
    assert [i.points for i in lexical_signals(c, t)] == [20.0]
    c.registration = RegistrationInfo(registered=True, privacy=True)
    labels = [i.label for i in registration_signals(c, t)]
    assert labels == ["domain is registered", "registrant hidden (privacy/redaction)"]
    c.abuse = [AbuseInfo(ip="203.0.113.1", score=30)]
    assert [i.points for i in hosting_signals(c, t)] == [6]
    for signal in SIGNALS:  # every signal accepts (candidate, target) and returns a list
        assert isinstance(signal(make_candidate(), t), list)


def test_observed_facts_compact_and_full() -> None:
    """
    The terminal view is compact; the report adds details and full lists.

    Returns:
        None
    """
    c = make_candidate()
    c.fuzzers = {"homoglyph"}
    c.dns = DnsInfo(status="registered", a=[f"203.0.113.{i}" for i in range(6)], mx=["mx.brandc0.com"],
                    spf="v=spf1 include:mailer.example ~all")
    c.page = PageInfo(reachable=True, final_url="https://brandc0.com/login", title="Login", status=200)
    c.subdomains = [SubdomainInfo(name="brandco.brandc0.com", brand=True)]
    c.notes = ["checked twice"]
    compact = {f.short: f for f in candidate_facts(c)}
    full = {f.short: f for f in candidate_facts(c, full=True)}
    assert compact["ips"].value.count(",") == 3 and full["ips"].value.count(",") == 5
    assert compact["mail auth"].value == "can send (SPF), no DMARC"
    assert "techniques" not in compact and full["techniques"].value == "homoglyph"
    assert "notes" not in compact and full["notes"].value == "checked twice"
    assert full["subdomains"].key == "subdomains" and "[brand]" in full["subdomains"].value
    assert [human_age(d) for d in (None, 12, 90, 1000)] == ["-", "12d", "3mo", "2y"]
