"""
Actionable recommendations derived from a scan result.

Shared by the terminal renderer (short lists) and the file report (full
lists), so both always say the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .mailsec import dmarc_policy, spf_allows_sending

if TYPE_CHECKING:  # pragma: no cover - imported for type hints only
    from .pipeline import ScanResult

# Urgency levels, most urgent first.
LEVELS: tuple[str, ...] = ("critical", "high", "medium", "info")


@dataclass(slots=True)
class Recommendation:
    """
    One recommended action.

    Attributes:
        level (str): One of `LEVELS`.
        text (str): What to do (without the items).
        items (list[str]): Domains / hosts / values it applies to (may be empty).
    """

    level: str
    text: str
    items: list[str] = field(default_factory=list)


def build_recommendations(result: ScanResult) -> list[Recommendation]:
    """
    Turn the findings of a scan into a list of actions.

    Args:
        result (ScanResult): Scan result.
    Returns:
        list[Recommendation]: Actions, most urgent first.
    """
    t, cands = result.target, result.candidates
    recs: list[Recommendation] = []
    # domains found only because one of their subdomains abuses the brand
    # (often shared hosting) go into the "hosts to block" list instead
    only_sub = {c.ascii for c in cands if c.fuzzers <= {"brand-subdomain", "ct"} and "brand-subdomain" in c.fuzzers}
    malicious = [c.domain for c in cands if c.category == "MALICIOUS" and c.ascii not in only_sub]
    suspicious = [c.domain for c in cands if c.category == "SUSPICIOUS"]
    brand_hosts = [sd.name for c in cands if c.category != "DEFENSIVE" for sd in c.subdomains if sd.brand]
    mail = [c.domain for c in cands if c.registered and c.category != "DEFENSIVE"
            and (c.dns.mx or spf_allows_sending(c.dns.spf))]
    free = [c.domain for c in sorted(cands, key=lambda x: (-x.homograph, -x.lexical)) if c.category == "AVAILABLE"]
    if malicious:
        recs.append(Recommendation("critical", "Request takedown and block at proxy/DNS level", malicious))
    if brand_hosts:
        recs.append(Recommendation("critical", "Block hosts impersonating the brand in a subdomain", brand_hosts))
    if suspicious:
        recs.append(Recommendation("high", "Monitor closely (content may switch to phishing)", suspicious))
    if mail:
        recs.append(Recommendation("medium", f"Add mail-capable lookalikes (MX or SPF senders) to the e-mail "
                                             f"gateway blocklist ({len(mail)})", mail))
    if dmarc_policy(t.dns.dmarc) in (None, "none"):
        recs.append(Recommendation("medium", f"Publish an enforcing DMARC policy for {t.domain} "
                                             "(p=quarantine or p=reject)"))
    if not t.dns.spf:
        recs.append(Recommendation("medium", f"Publish an SPF record ending in -all for {t.domain}"))
    if free:
        recs.append(Recommendation("info", "Consider defensive registration of", free))
    if t.favicon_mmh3 is not None:
        recs.append(Recommendation("info", "Hunt clones on Shodan", [f"http.favicon.hash:{t.favicon_mmh3}"]))
    return recs
