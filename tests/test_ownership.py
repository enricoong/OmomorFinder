"""
Tests for brand-ownership evidence (official country sites must not be
flagged as threats) and for the parallel VirusTotal worker selection.
"""

from types import SimpleNamespace

import pytest

from omomorfinder.cli import parse_trusted
from omomorfinder.content import analyze_html
from omomorfinder.models import Candidate, DnsInfo, PageInfo, TargetProfile
from omomorfinder.pipeline.reputation import VirusTotalWorker
from omomorfinder.scoring import Scorer
from omomorfinder.tlscert import name_covers, parse_peercert

TARGET_HTML = """<html><head><title>Brandco coffee</title>
<link rel="alternate" hreflang="it" href="https://www.brandco.it/">
<link rel="alternate" hreflang="en-us" href="https://www.brandcousa.com/en">
<link rel="icon" href="/favicon.png"></head>
<body><a href="https://www.brandco.se/">Sverige</a> <a href="/about">About</a>
<a href="https://www.facebook.com/brandco">Facebook</a> <a href="http://[broken">x</a></body></html>"""


def make_target(**page_kw) -> TargetProfile:
    """
    Target "brandco.com" whose homepage links to its country sites.

    Args:
        **page_kw: PageInfo attributes to override.
    Returns:
        TargetProfile: Target with an analysed homepage.
    """
    t = TargetProfile(input="brandco.com", domain="brandco.com", ascii="brandco.com", name="brandco", suffix="com")
    t.dns = DnsInfo(status="registered", ns=["a.ns.cloudflare.com"])
    t.page = PageInfo(reachable=True)
    analyze_html(TARGET_HTML, "https://www.brandco.com/", ["brandco"], t.page)
    for key, value in page_kw.items():
        setattr(t.page, key, value)
    return t


def phishing_like(domain: str, **page_kw) -> Candidate:
    """
    Registered candidate whose page looks like a phishing clone.

    Login form plus brand mentions is the MALICIOUS rule, and it is also
    exactly what an official country site looks like.

    Args:
        domain (str): ASCII domain, e.g. "brandco.it".
        **page_kw: PageInfo attributes to override.
    Returns:
        Candidate: The candidate.
    """
    name, suffix = domain.split(".", 1)
    c = Candidate(domain=domain, ascii=domain, name=name, suffix=suffix, fuzzers={"tld-swap"}, lexical=0.9)
    c.dns = DnsInfo(status="registered", a=["203.0.113.9"], ns=["b.ns.cloudflare.com"], mx=["mx." + domain])
    c.page = PageInfo(reachable=True, has_login_form=True, brand_mentions=3, final_url=f"https://www.{domain}/")
    for key, value in page_kw.items():
        setattr(c.page, key, value)
    return c


def test_links_and_alternates_are_extracted() -> None:
    """
    hreflang alternates and absolute links are collected; relative and
    malformed links are ignored without breaking the analysis.

    Returns:
        None
    """
    page = make_target().page
    assert page.alternate_hosts == ["brandco.it", "brandcousa.com"]
    assert page.linked_hosts == ["brandco.se", "facebook.com"]
    assert page.title == "Brandco coffee"


def test_lookalike_not_vouched_stays_malicious() -> None:
    """
    Control case: without ownership evidence the clone-like page is MALICIOUS.

    Returns:
        None
    """
    c = phishing_like("brandco.de")
    Scorer(make_target()).score(c)
    assert c.category == "MALICIOUS"


@pytest.mark.parametrize("domain, phrase", [
    ("brandco.it", "language/country sites"),
    ("brandco.se", "linked from the homepage"),
])
def test_country_site_listed_by_target_is_owned(domain: str, phrase: str) -> None:
    """
    A site listed on the target's own homepage is classified as owned.

    Args:
        domain (str): Candidate domain.
        phrase (str): Expected wording of the reason.
    Returns:
        None
    """
    c = phishing_like(domain)
    Scorer(make_target()).score(c)
    assert c.category == "DEFENSIVE"
    reason = c.breakdown[-1].label
    assert reason.startswith("owned by the brand") and phrase in reason
    assert c.score < 20


def test_redirect_to_vouched_brand_site_is_owned() -> None:
    """
    brandco.us redirecting to brandcousa.com (listed by the target) is owned,
    while a redirect to a non-brand linked site (facebook.com) proves nothing.

    Returns:
        None
    """
    scorer = Scorer(make_target())
    owned = phishing_like("brandco.us", final_url="https://www.brandcousa.com/en")
    scorer.score(owned)
    assert owned.category == "DEFENSIVE"
    other = phishing_like("brandco.fr", final_url="https://www.facebook.com/brandco")
    scorer.score(other)
    assert other.category == "MALICIOUS"


def test_certificate_evidence() -> None:
    """
    A certificate also valid for the target, or issued to the same company,
    proves ownership; a different company does not.

    Returns:
        None
    """
    scorer = Scorer(make_target(cert_org="Brandco S.p.A.", cert_names=["brandco.com", "*.brandco.com"]))
    shared = phishing_like("brandco.pt", cert_names=["brandco.pt", "*.brandco.com"])
    same_org = phishing_like("brandco.gr", cert_org="BRANDCO SPA", cert_names=["brandco.gr"])
    other_org = phishing_like("brandco.ro", cert_org="Evil Ltd", cert_names=["brandco.ro"])
    for c in (shared, same_org, other_org):
        scorer.score(c)
    assert shared.category == "DEFENSIVE" and "also valid for brandco.com" in shared.breakdown[-1].label
    assert same_org.category == "DEFENSIVE" and "same company" in same_org.breakdown[-1].label
    assert other_org.category == "MALICIOUS"


def test_trusted_domains() -> None:
    """
    Domains declared with --trusted (and their subdomains) are owned.

    Returns:
        None
    """
    c = phishing_like("brandco.cz")
    Scorer(make_target(), trusted=["brandco.cz"]).score(c)
    assert c.category == "DEFENSIVE" and "--trusted" in c.breakdown[-1].label


def test_owned_but_listed_in_feed_gets_a_note() -> None:
    """
    A brand-owned site found in a threat feed is kept as owned but flagged
    as possibly compromised.

    Returns:
        None
    """
    c = phishing_like("brandco.it")
    c.feeds = {"OpenPhish"}
    scorer = Scorer(make_target())
    scorer.score(c)
    scorer.score(c)  # scoring twice must not duplicate the note
    assert c.category == "DEFENSIVE"
    assert c.notes == ["brand-owned site flagged by threat intelligence: it may be compromised"]


def test_parse_peercert_and_wildcards() -> None:
    """
    Organisation and SAN names are read from a decoded certificate, and
    wildcards cover exactly one label.

    Returns:
        None
    """
    cert = {"subject": ((("countryName", "IT"),), (("organizationName", "Brandco S.p.A."),)),
            "subjectAltName": (("DNS", "Brandco.com"), ("DNS", "*.brandco.com"), ("IP Address", "1.2.3.4"))}
    assert parse_peercert(cert) == ("Brandco S.p.A.", ["brandco.com", "*.brandco.com"])
    assert parse_peercert({}) == (None, [])
    assert name_covers("*.brandco.com", "www.brandco.com")
    assert not name_covers("*.brandco.com", "brandco.com")
    assert not name_covers("*.brandco.com", "a.b.brandco.com")
    assert name_covers("brandco.it", "brandco.it")


def test_parse_trusted(tmp_path) -> None:
    """
    --trusted accepts a comma list or @file (with comments) and rejects URLs.

    Args:
        tmp_path: pytest temporary directory.
    Returns:
        None
    """
    assert parse_trusted("Brandco.it, brandcousa.com") == ["brandco.it", "brandcousa.com"]
    assert parse_trusted("bràndco.it") == ["xn--brndco-jta.it"]
    owned = tmp_path / "owned.txt"
    owned.write_text("# official sites\nbrandco.se\n\nbrandco.de  # Germany\n", encoding="utf-8")
    assert parse_trusted(f"@{owned}") == ["brandco.se", "brandco.de"]
    assert parse_trusted(None) == []
    with pytest.raises(SystemExit):
        parse_trusted("https://brandco.it/")


def make_worker(pool: list[Candidate], ready: set[int]) -> VirusTotalWorker:
    """
    VirusTotal worker on a stub context (selection logic only, no network).

    Args:
        pool (list[Candidate]): Candidates.
        ready (set[int]): Enriched candidate ids.
    Returns:
        VirusTotalWorker: The worker.
    """
    settings = SimpleNamespace(rate_rules={}, vt_rate_per_min=4.0, vt_limit=25)
    ctx = SimpleNamespace(settings=settings)
    return VirusTotalWorker(ctx, Scorer(make_target()), pool, ready)


def test_vt_worker_picks_most_dangerous_eligible() -> None:
    """
    During enrichment only enriched, non-owned, not-yet-confirmed candidates
    scoring 40+ are eligible; afterwards any remaining one.

    Returns:
        None
    """
    owned = phishing_like("brandco.it")              # listed by the target: skip
    in_feed = phishing_like("brandco.ru")
    in_feed.feeds = {"OpenPhish"}                     # already conclusive: skip
    best = phishing_like("brandco.de")
    pending = phishing_like("brandco.nl")             # enrichment not finished
    weak = phishing_like("brandco.at", has_login_form=False, brand_mentions=0, reachable=False)
    weak.dns.mx = []
    pool = [owned, in_feed, best, pending, weak]
    worker = make_worker(pool, {id(owned), id(in_feed), id(best), id(weak)})
    assert worker._pick() is best
    best.vt = object()  # pretend it was checked
    assert worker._pick() is None  # weak scores < 40 and pending is not ready yet
    worker.finish_analysis()
    assert worker._pick() in (pending, weak)
