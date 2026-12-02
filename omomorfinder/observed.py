"""
What was observed about a candidate, as display-ready facts.

Single source for the "observed data" shown in the terminal detail cards
(compact) and in the Markdown report (complete), so both always present
the same information in the same order and format.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import mailsec
from .models import Candidate


@dataclass(slots=True)
class Fact:
    """
    One observed fact.

    Attributes:
        short (str): Compact label (terminal).
        label (str): Descriptive label (report).
        value (str): Plain-text value (not escaped, not truncated).
        key (str): Stable identifier, for renderers that draw some facts
            specially (e.g. "subdomains").
        muted (bool): Secondary information (e.g. a fetch error).
    """

    short: str
    label: str
    value: str
    key: str = ""
    muted: bool = False


def human_age(days: int | None) -> str:
    """
    Compact age of a registration.

    Args:
        days (int | None): Age in days.
    Returns:
        str: "12d", "5mo", "3y" or "-".
    """
    if days is None:
        return "-"
    if days < 60:
        return f"{days}d"
    if days < 730:
        return f"{days // 30}mo"
    return f"{days // 365}y"


def _join(items: list[str], limit: int | None, sep: str = ", ") -> str:
    """
    Join the first items of a list.

    Args:
        items (list[str]): Values.
        limit (int | None): Maximum items (None = all).
        sep (str): Separator.
    Returns:
        str: Joined text, "-" when empty.
    """
    return sep.join(items[:limit]) or "-"


def candidate_facts(c: Candidate, full: bool = False) -> list[Fact]:
    """
    Facts observed about a candidate, in display order.

    Args:
        c (Candidate): Candidate.
        full (bool): Complete lists and report-only details (techniques,
            raw SPF/DMARC, HTTP status, certificate, feeds, notes) instead
            of the compact terminal view.
    Returns:
        list[Fact]: Facts (only those with data, plus the basic DNS ones).
    """
    facts = [Fact("ascii", "Domain (ASCII)", c.ascii)]
    if full:
        facts.append(Fact("techniques", "Techniques", _join(sorted(c.fuzzers), None)))
    return [*facts, *_dns_facts(c, full), *_registration_facts(c, full), *_page_facts(c, full),
            *_evidence_facts(c, full)]


def _dns_facts(c: Candidate, full: bool) -> list[Fact]:
    """
    Addresses, hosting reputation, name servers, mail servers and posture.

    Args:
        c (Candidate): Candidate.
        full (bool): Complete lists and raw SPF/DMARC records.
    Returns:
        list[Fact]: DNS facts.
    """
    few = None if full else 3  # list sizes of the compact view
    facts = [Fact("ips", "IP addresses", _join(c.dns.ips, None if full else 4))]
    if c.abuse:
        hosting = [f"{a.ip} {a.isp or '?'} [{a.country or '?'}] abuse {a.score}" for a in c.abuse]
        facts.append(Fact("hosting", "Hosting", _join(hosting, None if full else 2, "; ")))
    facts += [Fact("ns", "Name servers", _join(c.dns.ns, few)), Fact("mx", "MX", _join(c.dns.mx, few))]
    if c.dns.spf or c.dns.dmarc:
        facts.append(Fact("mail auth", "Mail posture", mailsec.describe(c.dns)))
        if full:
            facts.append(Fact("spf/dmarc", "SPF / DMARC", f"{c.dns.spf or '-'}  |  {c.dns.dmarc or '-'}"))
    return facts


def _registration_facts(c: Candidate, full: bool) -> list[Fact]:
    """
    Registrar, registrant and creation date (and the data source).

    Args:
        c (Candidate): Candidate.
        full (bool): Include where the data came from.
    Returns:
        list[Fact]: Registration facts (empty without RDAP/WHOIS data).
    """
    reg = c.registration
    if reg is None:
        return []
    owner = reg.registrant_org or reg.registrant_name or ("redacted" if reg.privacy else "-")
    facts = [Fact("registrar", "Registrar", reg.registrar or "-"),
             Fact("registrant", "Registrant", owner),
             Fact("created", "Created", reg.created.date().isoformat() if reg.created else "-")]
    if full:
        facts.append(Fact("source", "Registration source", reg.source + (f" ({reg.error})" if reg.error else "")))
    return facts


def _evidence_facts(c: Candidate, full: bool) -> list[Fact]:
    """
    Subdomains, logo match, screenshot, feeds, VirusTotal, CT, urlscan, notes.

    Args:
        c (Candidate): Candidate.
        full (bool): Include feeds and notes, more CT issuers.
    Returns:
        list[Fact]: Evidence facts.
    """
    vis, facts = c.visual, []
    if c.subdomains or c.wildcard_dns:
        subs = ["wildcard DNS (any subdomain resolves)"] if c.wildcard_dns else []
        subs += [sd.name + "".join(f" [{m}]" for m, on in (("brand", sd.brand), ("credential", sd.credential)) if on)
                 for sd in c.subdomains[:20]]
        more = f" (+{len(c.subdomains) - 20} more)" if len(c.subdomains) > 20 else ""
        facts.append(Fact("subdomains", "Subdomains", ", ".join(subs) + more, key="subdomains"))
    if vis and (vis.matched_url or vis.favicon_match):
        facts.append(Fact("logo match", "Logo match", f"{vis.logo_similarity:.0%}  {vis.matched_url or ''}".strip()))
    if vis and vis.screenshot_path:
        facts.append(Fact("screenshot", "Screenshot", vis.screenshot_path))
    if full and (c.feeds or c.feed_subdomains):
        facts.append(Fact("feeds", "Threat feeds", ", ".join(sorted(c.feeds | c.feed_subdomains))))
    if c.vt and not c.vt.error:
        facts.append(Fact("virustotal", "VirusTotal", f"{c.vt.malicious} malicious, {c.vt.suspicious} suspicious, "
                                                      f"reputation {c.vt.reputation}"))
    if c.ct and c.ct.count:
        last = c.ct.last_seen.date().isoformat() if c.ct.last_seen else "?"
        issuers = ", ".join(c.ct.issuers[: 3 if full else 2])
        facts.append(Fact("ct logs", "CT logs", f"{c.ct.count} certificates, latest {last} ({issuers})"))
    if c.urlscan and c.urlscan.result_url:
        facts.append(Fact("urlscan", "urlscan.io", c.urlscan.result_url))
    if full and c.notes:
        facts.append(Fact("notes", "Notes", "; ".join(c.notes)))
    return facts


def _page_facts(c: Candidate, full: bool) -> list[Fact]:
    """
    Facts about the homepage (or why it could not be analysed).

    Args:
        c (Candidate): Candidate.
        full (bool): Include report-only details.
    Returns:
        list[Fact]: Page facts.
    """
    page = c.page
    if page is None:
        return []
    if page.filtered:
        return [Fact("web", "Web", "blocked by the local web filter", muted=True)]
    if not page.reachable:
        return [Fact("web", "Web", page.error, muted=True)] if page.error else []
    facts = [Fact("final url", "Final URL", page.final_url or "-"), Fact("title", "Page title", page.title or "-")]
    if full:
        facts.append(Fact("status", "HTTP status", str(page.status)))
    if page.phishing_keywords:
        facts.append(Fact("lexicon", "Phishing lexicon", _join(page.phishing_keywords, None if full else 6)))
    if page.parking_reasons:
        facts.append(Fact("parking", "Parking", _join(page.parking_reasons, None if full else 3, "; ")))
    if full and page.external_form_actions:
        facts.append(Fact("forms", "Forms post to", ", ".join(page.external_form_actions)))
    if full and (page.cert_org or page.cert_names):
        facts.append(Fact("certificate", "TLS certificate",
                          f"{page.cert_org or 'no organisation (DV)'}; names: {', '.join(page.cert_names[:6])}"))
    return facts
