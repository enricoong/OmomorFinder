"""
Explainable relevance index (0-100) and classification.

How a score is built:

  1. every *signal function* below looks at one aspect of a candidate
     (name, registration, mail, hosting, reputation, page content, logo,
     text, subdomains) and returns `ScoreItem`s: a group, a human readable
     reason and the points it adds (or removes);
  2. `SIGNALS` lists them in display order: to add a new signal, write a
     function with the same signature and append it there;
  3. if the domain belongs to the brand (`ownership.OwnershipChecker`), a
     final item removes 90% (proof) or 75% (hints) of the total;
  4. the total, clamped to 0-100, gives the risk level, and `classify`
     assigns the category with ordered rules.

Every point is therefore visible, and explained, in the output.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

from .content import host_of, parking_nameservers, same_site
from .mailsec import dmarc_policy, mail_locked, spf_allows_sending
from .models import Candidate, ScoreItem, TargetProfile, utcnow
from .ownership import OwnershipChecker, OwnershipEvidence

RISK_LEVELS: tuple[tuple[int, str], ...] = ((80, "CRITICAL"), (60, "HIGH"), (40, "MEDIUM"), (20, "LOW"), (0, "INFO"))

CATEGORIES: tuple[str, ...] = (
    "MALICIOUS", "SUSPICIOUS", "PARKED", "COMPETITOR", "REGISTERED", "DEFENSIVE", "UNVERIFIED", "AVAILABLE",
)

# Share of the total removed when the domain belongs to the brand.
OWNED_REDUCTION = 0.9      # verifiable proof
DEFENSIVE_REDUCTION = 0.75  # circumstantial hints only
COMPROMISED_NOTE = "brand-owned site flagged by threat intelligence: it may be compromised"


def risk_level(score: int) -> str:
    """
    Map a score to a risk level.

    Args:
        score (int): Relevance index 0-100.
    Returns:
        str: CRITICAL, HIGH, MEDIUM, LOW or INFO.
    """
    for threshold, name in RISK_LEVELS:
        if score >= threshold:
            return name
    return "INFO"


def top_reasons(c: Candidate, limit: int = 3) -> list[ScoreItem]:
    """
    The strongest reasons behind a score, for the "why" column.

    Positive contributions come first (largest first); a reduction, when
    present, is always included because it explains a low score on an
    otherwise suspicious-looking domain.

    Args:
        c (Candidate): Scored candidate.
        limit (int): Maximum number of reasons.
    Returns:
        list[ScoreItem]: Selected contributions.
    """
    positive = sorted((i for i in c.breakdown if i.points > 0), key=lambda i: -i.points)
    negative = [i for i in c.breakdown if i.points < 0]
    picked = positive[: limit - (1 if negative else 0)] + negative[:1]
    return picked[:limit]


def _more(names: list[str]) -> str:
    """
    "first (+N more)" description of a non-empty list of names.

    Args:
        names (list[str]): Names (at least one).
    Returns:
        str: e.g. "login.example.com (+2 more)".
    """
    return names[0] + (f" (+{len(names) - 1} more)" if len(names) > 1 else "")


# ---------------------------------------------------------------- signals
# Each signal: (candidate, target) -> list of ScoreItem. Only the lexical
# signals apply to unregistered domains (see Scorer.score).

def lexical_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    How closely the name imitates the target (0-25 points, +8 if homograph).

    Args:
        c (Candidate): Candidate.
        target (TargetProfile): Target (unused, uniform signature).
    Returns:
        list[ScoreItem]: Contributions.
    """
    items = []
    points = 25 * max(0.0, (c.lexical - 0.5) / 0.5)
    if points:
        items.append(ScoreItem("lexical", f"name similarity {c.lexical:.0%}", round(points, 1)))
    if c.homograph:
        items.append(ScoreItem("lexical", "visually indistinguishable from the target", 8))
    return items


def registration_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Registration facts: registered, recent, hidden owner, recent certificates.

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    reg = c.registration
    items = [ScoreItem("registration", "domain is registered", 10)]
    age = reg.age_days if reg else None
    if age is not None:
        for limit, points in ((30, 15), (180, 10), (365, 5)):
            if age < limit:
                items.append(ScoreItem("registration", f"registered {age} days ago", points))
                break
    if reg and reg.privacy:
        items.append(ScoreItem("registration", "registrant hidden (privacy/redaction)", 3))
    if c.ct and c.ct.count:
        if c.ct.last_seen and c.ct.last_seen > utcnow() - timedelta(days=30):
            items.append(ScoreItem("registration", "TLS certificate issued in the last 30 days", 6))
        else:
            items.append(ScoreItem("registration", f"{c.ct.count} TLS certificate(s) in CT logs", 3))
    return items


def mail_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Ability to receive (MX) and send (SPF/DMARC) e-mail: spoofing / BEC risk.

    Args:
        c (Candidate): Registered candidate (SPF/DMARC filled by the mail stage).
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    items = []
    if c.dns.mx:
        items.append(ScoreItem("infra", "mail server configured (spoofing / BEC capable)", 10))
        if c.page is not None and not c.page.reachable:
            items.append(ScoreItem("infra", "mail-only domain (no website)", 4))
    sends = spf_allows_sending(c.dns.spf)
    if mail_locked(c.dns):
        items.append(ScoreItem("infra", "mail locked down (no MX, SPF -all, DMARC reject): "
                                        "typical of protected domains", -6))
    elif sends:
        items.append(ScoreItem("infra", "SPF authorises mail senders: ready to send e-mail", 6))
        if dmarc_policy(c.dns.dmarc) in ("quarantine", "reject"):
            items.append(ScoreItem("infra", "DMARC published: its e-mail passes receiver checks", 2))
    elif sends is False:
        items.append(ScoreItem("infra", "SPF forbids sending mail (v=spf1 -all)", -4))
    return items


def hosting_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Reputation of the hosting IP addresses (AbuseIPDB).

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    for threshold, points in ((75, 12), (25, 6), (1, 2)):
        if c.max_abuse >= threshold:
            return [ScoreItem("infra", f"hosting IP abuse score {c.max_abuse}", points)]
    return []


def reputation_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Third-party verdicts: threat feeds, VirusTotal, urlscan.io.

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    items = []
    if c.feeds:
        items.append(ScoreItem("reputation", "listed in " + ", ".join(sorted(c.feeds)), 35))
    elif c.feed_subdomains:
        items.append(ScoreItem("reputation", "subdomains listed in " + ", ".join(sorted(c.feed_subdomains))
                               + " (possibly an abused shared platform)", 12))
    vt = c.vt
    if vt and not vt.error:
        if vt.malicious >= 3:
            items.append(ScoreItem("reputation", f"VirusTotal: {vt.malicious} engines malicious", 30))
        elif vt.malicious >= 1:
            items.append(ScoreItem("reputation", f"VirusTotal: {vt.malicious} engine(s) malicious", 18))
        if vt.suspicious:
            items.append(ScoreItem("reputation", f"VirusTotal: {vt.suspicious} suspicious", 6))
    if c.urlscan and c.urlscan.malicious:
        items.append(ScoreItem("reputation", "urlscan.io verdict: malicious", 20))
    return items


def page_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    What the homepage contains: brand, login forms, phishing tricks, parking.

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    page, items = c.page, []
    if page and page.filtered:
        items.append(ScoreItem("reputation", "blocked by the local web filter (vendor flags it as unsafe)", 6))
    elif page and page.reachable:
        items.append(ScoreItem("content", "website online", 3))
        if page.brand_mentions:
            items.append(ScoreItem("content", f"brand mentioned {page.brand_mentions}x", 8))
        if page.has_password:
            items.append(ScoreItem("content", "password field on page", 12))
        elif page.has_login_form:
            items.append(ScoreItem("content", "login form on page", 7))
        if page.external_form_actions:
            items.append(ScoreItem("content", "form posts to " + ", ".join(page.external_form_actions[:2]), 6))
        if len(page.phishing_keywords) >= 2:
            items.append(ScoreItem("content", "phishing lexicon: " + ", ".join(page.phishing_keywords[:4]), 5))
        if page.obfuscation:
            items.append(ScoreItem("content", "obfuscated JS: " + ", ".join(page.obfuscation[:3]), 5))
        if page.tls_valid is False:
            items.append(ScoreItem("content", "invalid TLS certificate", 2))
        if page.parked:
            items.append(ScoreItem("content", "parked / for sale / default page", -10))
    if parking_nameservers(c.dns.ns):
        items.append(ScoreItem("infra", "parking name servers", -8))
    return items


def visual_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Copied logo / favicon and, in deep mode, a page that looks like the target.

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (to tell images hotlinked from it).
    Returns:
        list[ScoreItem]: Contributions.
    """
    vis, items = c.visual, []
    if not vis:
        return items
    hotlinked = bool(vis.matched_url) and same_site(host_of(vis.matched_url), target.ascii)
    origin = " (loaded from target infrastructure: group site or hotlinking kit)" if hotlinked else ""
    if vis.favicon_match:
        items.append(ScoreItem("content", "exact copy of the target brand image" + origin, 18))
    elif vis.logo_similarity >= 0.92:
        items.append(ScoreItem("content", f"logo match {vis.logo_similarity:.0%}" + origin, 18))
    elif vis.logo_similarity >= 0.85:
        items.append(ScoreItem("content", f"logo similar {vis.logo_similarity:.0%}" + origin, 10))
    elif vis.orb_similarity >= 0.35:
        items.append(ScoreItem("content", f"logo keypoints match {vis.orb_similarity:.0%}", 8))
    if vis.screenshot_similarity >= 0.85:
        items.append(ScoreItem("content", f"page looks like the target ({vis.screenshot_similarity:.0%})", 12))
    return items


def text_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Textual similarity with the target site (TF-IDF, embeddings in deep mode).

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    similarity = max(c.text_similarity, c.semantic_similarity or 0.0)
    if similarity >= 0.6:
        return [ScoreItem("content", f"content similarity {similarity:.0%}", 12)]
    if similarity >= 0.35:
        return [ScoreItem("content", f"content similarity {similarity:.0%}", 6)]
    return []


def subdomain_signals(c: Candidate, target: TargetProfile) -> list[ScoreItem]:
    """
    Subdomains that use the brand or look like login pages; wildcard DNS.

    Args:
        c (Candidate): Registered candidate.
        target (TargetProfile): Target (unused).
    Returns:
        list[ScoreItem]: Contributions.
    """
    items = []
    brand = [sd.name for sd in c.subdomains if sd.brand]
    # a credential label counts when it resolves or comes from CT/feeds, not from a failed probe
    credential = [sd.name for sd in c.subdomains if sd.credential and (sd.ips or sd.sources - {"dns"})]
    if brand:
        items.append(ScoreItem("subdomain", f"brand used in subdomain {_more(brand)}", 20))
    if credential:
        items.append(ScoreItem("subdomain", f"credential-themed subdomain {_more(credential)}", 6))
    if c.wildcard_dns:
        items.append(ScoreItem("subdomain", "wildcard DNS: any subdomain resolves (used by phishing kits)", 3))
    return items


Signal = Callable[[Candidate, TargetProfile], list[ScoreItem]]

# Signals applied to registered domains, in display order.
SIGNALS: tuple[Signal, ...] = (
    registration_signals, mail_signals, hosting_signals, reputation_signals,
    page_signals, visual_signals, text_signals, subdomain_signals,
)


# ----------------------------------------------------------------- scorer
class Scorer:
    """
    Computes the relevance index and category of candidates.

    Args (constructor):
        target (TargetProfile): Analysed target.
        trusted (list[str] | None): Domains declared as owned (--trusted).
    """

    def __init__(self, target: TargetProfile, trusted: list[str] | None = None) -> None:
        """
        Bind the scorer to a target.

        Args:
            target (TargetProfile): Analysed target.
            trusted (list[str] | None): Domains declared as owned by the brand.
        Returns:
            None
        """
        self.target = target
        self.ownership = OwnershipChecker(target, trusted)

    def score(self, c: Candidate) -> None:
        """
        Compute breakdown, score, risk and category of a candidate (in place).

        Safe to call again after more data arrives: everything is recomputed.

        Args:
            c (Candidate): Candidate with all available enrichment.
        Returns:
            None
        """
        items = lexical_signals(c, self.target)
        evidence = OwnershipEvidence()
        if c.registered:
            for signal in SIGNALS:
                items += signal(c, self.target)
            evidence = self.ownership.evidence(c)
        total = sum(i.points for i in items)
        if evidence:
            reduction = self._ownership_item(c, evidence, total)
            items.append(reduction)
            total += reduction.points
        c.breakdown = items
        c.score = int(max(0, min(100, round(total))))
        c.risk = risk_level(c.score)
        c.category = self.classify(c, bool(evidence))

    @staticmethod
    def _ownership_item(c: Candidate, evidence: OwnershipEvidence, total: float) -> ScoreItem:
        """
        The score reduction of a brand-owned / defensive domain.

        Also notes a brand-owned site that threat intelligence flags: it
        stays DEFENSIVE, but it may have been compromised.

        Args:
            c (Candidate): Candidate (its notes may be extended).
            evidence (OwnershipEvidence): Non-empty evidence.
            total (float): Score before the reduction.
        Returns:
            ScoreItem: Negative contribution with the reasons.
        """
        owned = bool(evidence.proof)
        share = OWNED_REDUCTION if owned else DEFENSIVE_REDUCTION
        label = ("owned by the brand: " if owned else "likely defensive: ") + "; ".join(evidence.reasons)
        if owned and (c.feeds or (c.vt and c.vt.malicious >= 2)) and COMPROMISED_NOTE not in c.notes:
            c.notes.append(COMPROMISED_NOTE)
        return ScoreItem("registration", label, -round(total * share, 1))

    @staticmethod
    def classify(c: Candidate, owned: bool) -> str:
        """
        Assign the category of a scored candidate (first matching rule wins).

        Args:
            c (Candidate): Scored candidate.
            owned (bool): Ownership / defensive evidence was found.
        Returns:
            str: One of `CATEGORIES`.
        """
        if not c.registered:
            unknown = c.dns.status == "unknown" and (c.registration is None or c.registration.registered is None)
            return "UNVERIFIED" if unknown else "AVAILABLE"
        if owned:
            return "DEFENSIVE"
        page, vis = c.page, c.visual
        login = bool(page and (page.has_password or page.has_login_form))
        brand = bool(page and page.brand_mentions)
        logo = bool(vis and (vis.favicon_match or vis.logo_similarity >= 0.9))
        text_sim = max(c.text_similarity, c.semantic_similarity or 0.0)
        brand_sub = any(sd.brand for sd in c.subdomains)
        confirmed = bool(c.feeds or (c.vt and c.vt.malicious >= 2) or (c.urlscan and c.urlscan.malicious))
        clone = login and (brand or logo or text_sim >= 0.6 or brand_sub)
        if confirmed or clone or (brand_sub and c.feed_subdomains):
            return "MALICIOUS"
        if not login and ((page and page.parked) or parking_nameservers(c.dns.ns)):
            return "PARKED"
        if page and page.reachable and not (brand or login or logo) and \
                (c.text_similarity >= 0.25 or (c.semantic_similarity or 0) >= 0.55):
            return "COMPETITOR"
        return "SUSPICIOUS" if c.score >= 45 else "REGISTERED"
