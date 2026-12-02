"""
Detailed scan report in Markdown (written with `-o DIR`, format "md").

Readable in any text editor and nicely rendered on GitHub/GitLab. Unlike
the terminal view it is complete: every threat with its full score
breakdown and observed data, the brand-owned domains with their proof,
the unregistered lookalikes and the full recommendation lists.

Text coming from analysed websites (titles, URLs) is attacker controlled:
it is escaped so it can never inject links, images or HTML in the report.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

from . import __app_name__, __version__, mailsec
from .advice import build_recommendations
from .models import Candidate, utcnow
from .scoring import CATEGORIES, risk_level, top_reasons

if TYPE_CHECKING:  # pragma: no cover - imported for type hints only
    from .pipeline import ScanResult

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+!|~])")
MAX_AVAILABLE = 60

CATEGORY_MEANING: dict[str, str] = {
    "MALICIOUS": "phishing evidence (feeds, VirusTotal/urlscan, login + brand/logo/cloned content)",
    "SUSPICIOUS": "many risk signals, no direct proof",
    "PARKED": "parked / for sale / default page: latent risk",
    "COMPETITOR": "similar content without brand or login",
    "REGISTERED": "registered, few signals",
    "DEFENSIVE": "owned by the brand (official site or defensive registration)",
    "UNVERIFIED": "DNS state could not be determined",
    "AVAILABLE": "not registered: candidate for defensive registration",
}


def md(text: object, limit: int = 160) -> str:
    """
    Escape a value for a Markdown table cell or line.

    Args:
        text (object): Any value (converted with str()).
        limit (int): Maximum length kept.
    Returns:
        str: Single-line, escaped text ("-" when empty).
    """
    value = " ".join(str(text if text is not None else "").split())[:limit]
    return _MD_SPECIAL.sub(r"\\\1", value) if value else "-"


def age(days: int | None) -> str:
    """
    Compact age of a registration.

    Args:
        days (int | None): Age in days.
    Returns:
        str: "12d", "5mo", "3y" or "-".
    """
    if days is None:
        return "-"
    return f"{days}d" if days < 60 else f"{days // 30}mo" if days < 730 else f"{days // 365}y"


def facts(c: Candidate) -> list[tuple[str, str]]:
    """
    Observed data of a candidate as (label, escaped value) pairs.

    Args:
        c (Candidate): Candidate.
    Returns:
        list[tuple[str, str]]: Rows to print (only the available ones).
    """
    reg, p, v = c.registration, c.page, c.visual
    rows = [("Domain (ASCII)", md(c.ascii)), ("Techniques", md(", ".join(sorted(c.fuzzers))))]
    rows.append(("IP addresses", md(", ".join(c.dns.ips))))
    if c.abuse:
        rows.append(("Hosting", md("; ".join(f"{a.ip} {a.isp or '?'} [{a.country or '?'}] abuse {a.score}"
                                             for a in c.abuse))))
    rows += [("Name servers", md(", ".join(c.dns.ns))), ("MX", md(", ".join(c.dns.mx)))]
    if c.dns.spf or c.dns.dmarc:
        rows.append(("Mail posture", md(mailsec.describe(c.dns))))
        rows.append(("SPF / DMARC", md(f"{c.dns.spf or '-'}  |  {c.dns.dmarc or '-'}", 300)))
    if reg:
        rows += [("Registrar", md(reg.registrar)),
                 ("Registrant", md(reg.registrant_org or reg.registrant_name or ("redacted" if reg.privacy else None))),
                 ("Created", md(reg.created.date().isoformat() if reg.created else None)),
                 ("Registration source", md(reg.source + (f" ({reg.error})" if reg.error else "")))]
    if p and p.reachable and not p.filtered:
        rows += [("Final URL", md(p.final_url, 300)), ("Page title", md(p.title)), ("HTTP status", md(p.status))]
        if p.phishing_keywords:
            rows.append(("Phishing lexicon", md(", ".join(p.phishing_keywords))))
        if p.parking_reasons:
            rows.append(("Parking", md("; ".join(p.parking_reasons))))
        if p.external_form_actions:
            rows.append(("Forms post to", md(", ".join(p.external_form_actions))))
        if p.cert_org or p.cert_names:
            rows.append(("TLS certificate", md(f"{p.cert_org or 'no organisation (DV)'}; "
                                               f"names: {', '.join(p.cert_names[:6])}", 300)))
    elif p and p.filtered:
        rows.append(("Web", "blocked by the local web filter"))
    elif p and p.error:
        rows.append(("Web", md(p.error)))
    if c.subdomains:
        subs = [f"{s.name}{' [brand]' if s.brand else ''}{' [credential]' if s.credential else ''}"
                for s in c.subdomains[:20]]
        more = f" (+{len(c.subdomains) - 20} more)" if len(c.subdomains) > 20 else ""
        rows.append(("Subdomains", md(", ".join(subs) + more, 1200)))
    if c.wildcard_dns:
        rows.append(("Wildcard DNS", "yes (any subdomain resolves)"))
    if v and (v.matched_url or v.favicon_match):
        rows.append(("Logo match", md(f"{v.logo_similarity:.0%}  {v.matched_url or ''}", 300)))
    if v and v.screenshot_path:
        rows.append(("Screenshot", md(v.screenshot_path, 300)))
    if c.feeds or c.feed_subdomains:
        rows.append(("Threat feeds", md(", ".join(sorted(c.feeds | c.feed_subdomains)))))
    if c.vt and not c.vt.error:
        rows.append(("VirusTotal", md(f"{c.vt.malicious} malicious, {c.vt.suspicious} suspicious, "
                                      f"reputation {c.vt.reputation}")))
    if c.ct and c.ct.count:
        last = c.ct.last_seen.date().isoformat() if c.ct.last_seen else "?"
        rows.append(("CT logs", md(f"{c.ct.count} certificates, latest {last} ({', '.join(c.ct.issuers[:3])})")))
    if c.urlscan and c.urlscan.result_url:
        rows.append(("urlscan.io", md(c.urlscan.result_url, 300)))
    if c.notes:
        rows.append(("Notes", md("; ".join(c.notes), 600)))
    return rows


def render_markdown(result: ScanResult) -> str:
    """
    Build the full Markdown report of a scan.

    Args:
        result (ScanResult): Scan result.
    Returns:
        str: Markdown document.
    """
    t, cands = result.target, result.candidates
    out: list[str] = []
    w = out.append
    started = result.started or utcnow()
    registered = [c for c in cands if c.registered]
    threats = [c for c in registered if c.category != "DEFENSIVE"]
    owned = [c for c in registered if c.category == "DEFENSIVE"]
    free = sorted((c for c in cands if c.category == "AVAILABLE"), key=lambda c: (-c.homograph, -c.lexical))
    s = result.settings

    w(f"# {__app_name__} report: {md(t.domain)}\n")
    w("| | |\n|---|---|")
    w(f"| Target | {md(t.domain)}{f' ({md(t.ascii)})' if t.ascii != t.domain else ''} |")
    w(f"| Started | {started.strftime('%Y-%m-%d %H:%M UTC')} |")
    w(f"| Duration | {result.duration:.0f} s |")
    w(f"| Profile | {md(s.get('profile', '-'))}, TLDs: {md(s.get('tld_mode', '-'))} |")
    if s.get("trusted"):
        w(f"| Trusted domains | {md(', '.join(s['trusted']))} |")
    w(f"| Lookalikes | {result.generated:,} generated, {result.discovered:,} discovered, "
      f"{len(registered):,} registered |")
    w(f"| Tool | {__app_name__} {__version__} |\n")

    w("## Target\n")
    w("| | |\n|---|---|")
    w(f"| IP addresses | {md(', '.join(t.dns.ips))} |")
    w(f"| Name servers | {md(', '.join(t.dns.ns))} |")
    w(f"| MX | {md(', '.join(t.dns.mx))} |")
    w(f"| SPF | {md(t.dns.spf, 300)} |")
    w(f"| DMARC | {md(t.dns.dmarc, 300)} |")
    if t.registration:
        r = t.registration
        w(f"| Registrar | {md(r.registrar)} |")
        w(f"| Registrant | {md(r.registrant_org or r.registrant_name)} |")
        w(f"| Created | {md(r.created.date().isoformat() if r.created else None)} |")
    if t.page:
        w(f"| Homepage | {md(t.page.final_url, 300)} — {md(t.page.title)} |")
        w(f"| Sites listed by the homepage | {len(t.page.alternate_hosts)} language/country versions, "
          f"{len(t.page.linked_hosts)} external links |")
    w("")

    w("## Services\n")
    w("| Service | Status |\n|---|---|")
    for name, status in result.services.items():
        w(f"| {md(name)} | {md(status)} |")
    w("")

    w("## Summary\n")
    counts = Counter(c.category for c in cands)
    w("| Category | Domains | Meaning |\n|---|---:|---|")
    for cat in CATEGORIES:
        if counts.get(cat):
            w(f"| {cat} | {counts[cat]:,} | {CATEGORY_MEANING[cat]} |")
    levels = Counter(risk_level(c.score) for c in threats)
    w("\nRisk levels of the registered, non brand-owned domains: "
      + ", ".join(f"**{lvl}** {levels.get(lvl, 0)}" for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
      + " (80+ CRITICAL, 60+ HIGH, 40+ MEDIUM, 20+ LOW).\n")

    w(f"## Threats ({len(threats)})\n")
    if threats:
        w("| # | Domain | Score | Risk | Category | Age | Main reasons |\n|---:|---|---:|---|---|---|---|")
        for i, c in enumerate(threats, 1):
            reasons = "; ".join(f"{it.points:+.0f} {it.label}" for it in top_reasons(c))
            w(f"| {i} | {md(c.domain)} | {c.score} | {c.risk} | {c.category} | "
              f"{age(c.registration.age_days if c.registration else None)} | {md(reasons, 400)} |")
        w("")
        w("## Details\n")
        for i, c in enumerate(threats, 1):
            w(f"### {i}. {md(c.domain)} — {c.category}, {c.score} {c.risk}\n")
            w("| | |\n|---|---|")
            for label, value in facts(c):
                w(f"| {label} | {value} |")
            w("\n| Points | Group | Reason |\n|---:|---|---|")
            for it in sorted(c.breakdown, key=lambda x: -abs(x.points)):
                w(f"| {it.points:+.0f} | {it.group} | {md(it.label, 400)} |")
            w("")
    else:
        w("No registered lookalike outside the brand's own domains.\n")

    w(f"## Brand-owned domains ({len(owned)})\n")
    if owned:
        w("| Domain | Score | Why it is considered owned |\n|---|---:|---|")
        for c in owned:
            proof = next((it.label for it in c.breakdown if it.label.startswith(("owned by", "likely defensive"))), "")
            w(f"| {md(c.domain)} | {c.score} | {md(proof, 500)} |")
        w("")
    else:
        w("None identified.\n")

    w(f"## Unregistered lookalikes ({len(free):,})\n")
    if free:
        shown = free[:MAX_AVAILABLE]
        w("Most similar first" + (f" (first {len(shown)})" if len(free) > len(shown) else "") + ".\n")
        w("| Domain | ASCII | Similarity | Homograph | Techniques |\n|---|---|---:|---|---|")
        for c in shown:
            w(f"| {md(c.domain)} | {md(c.ascii)} | {c.lexical:.0%} | {'yes' if c.homograph else ''} | "
              f"{md(', '.join(sorted(c.fuzzers)))} |")
        w("")

    recs = build_recommendations(result)
    if recs:
        w("## Recommendations\n")
        for rec in recs:
            w(f"- **[{rec.level.upper()}]** {md(rec.text, 300)}")
            for item in rec.items[:200]:
                w(f"  - {md(item, 300)}")
            if len(rec.items) > 200:
                w(f"  - … {len(rec.items) - 200} more")
        w("")
    w(f"---\n*Generated by {__app_name__} {__version__} on {utcnow().strftime('%Y-%m-%d %H:%M UTC')}.*\n")
    return "\n".join(out)


def write_markdown(result: ScanResult, path: Path) -> Path:
    """
    Write the Markdown report to a file.

    Args:
        result (ScanResult): Scan result.
        path (Path): Destination file.
    Returns:
        Path: The written file.
    """
    path.write_text(render_markdown(result), encoding="utf-8")
    return path
