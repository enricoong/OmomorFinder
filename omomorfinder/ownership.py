"""
Is a lookalike operated by the brand itself?

Official country sites (lavazza.it for lavazza.com) and defensive
registrations look exactly like phishing to the content signals: same
logo, same text, a login form. This module collects the evidence that a
candidate belongs to the target company, in two strengths:

  * **proof**: things an impostor cannot forge (the target's own homepage
    lists the site, a CA-verified certificate shared with the target or
    issued to the same company, a redirect into those sites, an analyst
    declaration with --trusted);
  * **hints**: circumstantial evidence (redirect to the target, same
    registrant, name servers on the target domain, identical private name
    servers, mail handled by the target, same brand-protection registrar).

The scorer turns either into the DEFENSIVE category, with a larger score
reduction for proof than for hints.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .content import host_of, same_site
from .models import Candidate, TargetProfile
from .tlscert import name_covers

# Registrars specialised in corporate brand protection: a lookalike held by
# one of them, like the target, is almost always a defensive registration.
BRAND_PROTECTION_REGISTRARS: tuple[str, ...] = (
    "markmonitor", "csc corporate", "corporation service company", "com laude",
    "safenames", "nameshield", "ebrand", "brandsight", "comlaude", "gandi corporate",
    "fairwinds", "authentic web", "lexsynergy", "101domain grs", "akamai",
)
# Shared DNS providers: equal NS sets on these prove nothing.
SHARED_DNS: tuple[str, ...] = (
    "cloudflare", "awsdns", "domaincontrol", "azure-dns", "googledomains", "registrar-servers",
    "nsone", "ultradns", "dnsmadeeasy", "akam", "hostinger", "aruba", "register.it",
    "ovh", "gandi", "name.com", "namecheap", "wixdns", "squarespace", "dynect",
)
_CORP_SUFFIX = re.compile(r"\b(s\.?p\.?a|s\.?r\.?l|inc|llc|ltd|gmbh|corp(oration)?|co|company|limited|plc|ag|sa|bv|nv)\b\.?", re.I)


def normalise_org(org: str | None) -> str:
    """
    Normalise an organisation name for comparison.

    Args:
        org (str | None): Raw organisation name.
    Returns:
        str: Lower-case name without corporate suffixes and punctuation.
    """
    if not org:
        return ""
    cleaned = _CORP_SUFFIX.sub(" ", org.lower())
    return " ".join(re.sub(r"[^\w\s]", " ", cleaned).split())


@dataclass(slots=True)
class OwnershipEvidence:
    """
    Why a candidate is believed to belong to the brand.

    Attributes:
        proof (list[str]): Verifiable reasons (cannot be forged by an impostor).
        hints (list[str]): Circumstantial reasons.
    """

    proof: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        """
        Every reason, proof first.

        Returns:
            list[str]: Human readable reasons.
        """
        return [*self.proof, *self.hints]

    def __bool__(self) -> bool:
        """
        Whether there is any evidence at all.

        Returns:
            bool: True when at least one reason was found.
        """
        return bool(self.proof or self.hints)


class OwnershipChecker:
    """
    Compares candidates with the target to recognise the brand's own domains.

    Args (constructor):
        target (TargetProfile): Analysed target (homepage, certificate,
            registration and DNS are used).
        trusted (list[str] | None): Domains declared as owned (--trusted).
    """

    def __init__(self, target: TargetProfile, trusted: list[str] | None = None) -> None:
        """
        Pre-compute the target attributes used in every comparison.

        Args:
            target (TargetProfile): Analysed target.
            trusted (list[str] | None): Domains declared as owned by the brand.
        Returns:
            None
        """
        self.target = target
        reg, page = target.registration, target.page
        self.trusted = [d.lower().strip(".") for d in (trusted or []) if d.strip(".")]
        # sites the brand vouches for on its own homepage: hreflang
        # language/country versions and absolute links (country selector)
        self.alternates = set(page.alternate_hosts) if page else set()
        self.linked = set(page.linked_hosts) if page else set()
        self.cert_org = normalise_org(page.cert_org if page else None)
        self.cert_names = list(page.cert_names) if page else []
        self.org = normalise_org(reg.registrant_org if reg else None)
        self.registrar = (reg.registrar or "").lower() if reg else ""
        self.nameservers = set(target.dns.ns) | set(reg.nameservers if reg else [])

    def evidence(self, c: Candidate) -> OwnershipEvidence:
        """
        Collect every piece of ownership evidence for a candidate.

        Args:
            c (Candidate): Enriched, registered candidate.
        Returns:
            OwnershipEvidence: Proof and hints (empty when none).
        """
        return OwnershipEvidence(proof=self.proof(c), hints=self.hints(c))

    # ------------------------------------------------------------ proof
    def proof(self, c: Candidate) -> list[str]:
        """
        Verifiable reasons: analyst declaration, target homepage, certificates.

        Args:
            c (Candidate): Enriched candidate.
        Returns:
            list[str]: Human readable reasons (empty when none).
        """
        reasons = []
        if any(same_site(c.ascii, d) for d in self.trusted):
            reasons.append("declared as owned by the brand (--trusted)")
        reasons += self._homepage_reasons(c)
        cert = self._certificate_reason(c)
        if cert:
            reasons.append(cert)
        return reasons

    def vouched_by_target(self, host: str) -> str | None:
        """
        How the target's homepage refers to a host, if it does.

        Args:
            host (str): Hostname or registrable domain.
        Returns:
            str | None: "alternate" (hreflang), "linked" (absolute link) or None.
        """
        if any(same_site(h, host) for h in self.alternates):
            return "alternate"
        if any(same_site(h, host) for h in self.linked):
            return "linked"
        return None

    def _homepage_reasons(self, c: Candidate) -> list[str]:
        """
        The target homepage lists the candidate, or the candidate redirects
        to a brand site that the homepage lists.

        Args:
            c (Candidate): Enriched candidate.
        Returns:
            list[str]: Zero, one or two reasons.
        """
        t, page, reasons = self.target, c.page, []
        how = self.vouched_by_target(c.ascii)
        if how == "alternate":
            reasons.append(f"listed by {t.domain} as one of its language/country sites")
        elif how == "linked":
            reasons.append(f"linked from the homepage of {t.domain}")
        if page and page.final_url and not page.redirects_to_target:
            final = host_of(page.final_url)
            # the brand name in the destination excludes generic links (social networks)
            if final and not same_site(final, c.ascii) and t.name in final and self.vouched_by_target(final):
                reasons.append(f"redirects to {final}, a site linked by {t.domain}")
        return reasons

    def _certificate_reason(self, c: Candidate) -> str | None:
        """
        TLS certificate shared with the target, or issued to the same company.

        Args:
            c (Candidate): Enriched candidate.
        Returns:
            str | None: The reason, or None.
        """
        t, page = self.target, c.page
        names = page.cert_names if page else []
        if any(name_covers(n, h) for n in names for h in (t.ascii, "www." + t.ascii)):
            return f"its TLS certificate is also valid for {t.domain}"
        if any(name_covers(n, h) for n in self.cert_names for h in (c.ascii, "www." + c.ascii)):
            return f"covered by the TLS certificate of {t.domain}"
        if names and self.cert_org and normalise_org(page.cert_org) == self.cert_org:
            return f"CA-verified certificate issued to the same company ({page.cert_org})"
        return None

    # ------------------------------------------------------------ hints
    def hints(self, c: Candidate) -> list[str]:
        """
        Circumstantial reasons: redirect, registrant, DNS, mail, registrar.

        Args:
            c (Candidate): Enriched candidate.
        Returns:
            list[str]: Human readable reasons (empty when none).
        """
        t, reg, reasons = self.target, c.registration, []
        if c.page and c.page.redirects_to_target:
            reasons.append(f"redirects to {t.domain}")
        if reg and self.org and normalise_org(reg.registrant_org) == self.org:
            reasons.append(f"same registrant ({reg.registrant_org})")
        ns = set(c.dns.ns) | set(reg.nameservers if reg else [])
        if ns and any(n.endswith("." + t.ascii) for n in ns):
            reasons.append("name servers hosted on the target domain")
        elif ns and ns == self.nameservers and not any(s in " ".join(ns) for s in SHARED_DNS):
            reasons.append("identical private name servers")
        if c.dns.mx and all(m.endswith("." + t.ascii) or m == t.ascii for m in c.dns.mx):
            reasons.append("mail handled by the target domain")
        registrar = (reg.registrar or "").lower() if reg else ""
        if registrar and registrar == self.registrar and any(b in registrar for b in BRAND_PROTECTION_REGISTRARS):
            reasons.append(f"same brand-protection registrar ({reg.registrar})")
        return reasons
