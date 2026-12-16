"""
Build a simulated campaign from a recipient list.

The flow is: segment the recipients by audience, pick a fitting pretext for
each segment, fill the subject/body templates twice - once as a concrete
*preview* (a sample name filled in) and once with Gophish variables
(``{{.FirstName}}``, ``{{.URL}}`` …) for the staged artefacts - and wrap
everything in a `Campaign`. No e-mail is ever sent and no campaign is launched.
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import timedelta
from html import escape

from ..models import utcnow
from .landing import build_awareness_landing, build_login_landing
from .models import Campaign, GeneratedEmail, Recipient
from .scenarios import SCENARIOS_BY_ID, pick_scenario

# Sentinel used while building the HTML body so the link can be turned into an
# anchor after the surrounding text has been HTML-escaped.
_LINK_TOKEN = "\x00LINK\x00"

# Landing-page path per scenario kind (what the simulated link points at).
_LANDING_PATH = {"login": "accesso", "document": "documento"}


class CampaignError(ValueError):
    """Raised for user-facing campaign-building problems (bad scenario, …)."""


class _Safe(dict):
    """A format_map mapping that leaves unknown placeholders untouched."""

    def __missing__(self, key: str) -> str:
        """
        Return the placeholder itself when a key is absent.

        Args:
            key (str): Missing placeholder name.
        Returns:
            str: "{key}" so the template text is preserved.
        """
        return "{" + key + "}"


def fill(template: str, **values: str) -> str:
    """
    Fill a template, tolerating placeholders we do not provide.

    Args:
        template (str): Text with ``{placeholder}`` tokens.
        **values (str): Replacement values.
    Returns:
        str: The filled text (unknown placeholders are left as-is).
    """
    return template.format_map(_Safe(values))


def _deadline() -> str:
    """
    A plausible near-future deadline string (used in the pretexts).

    Returns:
        str: Date two days from now, formatted dd/mm/YYYY.
    """
    return (utcnow() + timedelta(days=2)).strftime("%d/%m/%Y")


def _default_spoof(brand_domain: str) -> str:
    """
    Derive a placeholder lookalike domain when none is supplied.

    Args:
        brand_domain (str): The legitimate company domain.
    Returns:
        str: A generated lookalike such as "example-secure.com".
    """
    label = brand_domain.split(".", 1)[0] if "." in brand_domain else brand_domain
    return f"{label}-secure.com"


def _to_html(body_text: str, href: str, link_label: str) -> str:
    """
    Turn a plain-text body into a simple, safe HTML body.

    The bare ``{link}`` line becomes a clickable anchor; everything else is
    HTML-escaped and line breaks are preserved.

    Args:
        body_text (str): Body with the link already replaced by `_LINK_TOKEN`.
        href (str): The anchor's href (a real spoof URL, or "{{.URL}}").
        link_label (str): The anchor's visible text.
    Returns:
        str: HTML fragment wrapped in a <div>.
    """
    escaped = escape(body_text).replace("\n", "<br>\n")
    anchor = f'<a href="{escape(href, quote=True)}">{escape(link_label)}</a>'
    escaped = escaped.replace(_LINK_TOKEN, anchor)
    return ('<div style="font-family:Segoe UI,Arial,sans-serif;font-size:15px;'
            f'line-height:1.6;color:#222">\n{escaped}\n</div>')


def _segment_recipients(recipients: list[Recipient], context: str,
                        forced_id: str | None) -> OrderedDict[str, list[Recipient]]:
    """
    Group recipients into audience segments.

    A forced scenario puts everyone in one segment. Otherwise recipients are
    grouped by their department (falling back to the campaign context, then to
    "everyone"), so each segment can get its own tailored pretext.

    Args:
        recipients (list[Recipient]): All recipients.
        context (str): Campaign-wide context keyword.
        forced_id (str | None): Forced scenario id, if any.
    Returns:
        OrderedDict[str, list[Recipient]]: Segment label -> recipients.
    """
    segments: OrderedDict[str, list[Recipient]] = OrderedDict()
    if forced_id:
        segments["everyone"] = list(recipients)
        return segments
    for r in recipients:
        key = r.department or context or "everyone"
        segments.setdefault(key, []).append(r)
    return segments


def _build_email(segment: str, recipients: list[Recipient], context: str,
                 forced_id: str | None, brand: str, spoof_domain: str) -> GeneratedEmail:
    """
    Generate the simulated e-mail for one segment.

    Args:
        segment (str): Segment label.
        recipients (list[Recipient]): Recipients in the segment.
        context (str): Campaign-wide context keyword.
        forced_id (str | None): Forced scenario id, if any.
        brand (str): Impersonated brand name.
        spoof_domain (str): Lookalike domain for sender and link.
    Returns:
        GeneratedEmail: The generated content (preview + Gophish variants).
    """
    scenario = pick_scenario(recipients, context, forced_id)
    sender_name = fill(scenario.sender_name, brand=brand)
    sender = f"{sender_name} <{scenario.sender_local}@{spoof_domain}>"
    path = _LANDING_PATH.get(scenario.landing, "accesso")
    preview_url = f"http://{spoof_domain}/{path}"
    deadline = _deadline()
    sample = recipients[0]
    sample_name = sample.first_name or "collega"

    base = dict(brand=brand, sender_name=sender_name, spoof_domain=spoof_domain, deadline=deadline)
    subject = fill(scenario.subject, first_name=sample_name, **base)
    gophish_subject = fill(scenario.subject, first_name="{{.FirstName}}", **base)

    body_preview = fill(scenario.body, first_name=sample_name, link=_LINK_TOKEN, **base)
    body_text = body_preview.replace(_LINK_TOKEN, preview_url)
    body_html = _to_html(body_preview, preview_url, preview_url)

    body_gophish = fill(scenario.body, first_name="{{.FirstName}}", link=_LINK_TOKEN, **base)
    gophish_html = _to_html(body_gophish, "{{.URL}}", "{{.URL}}")

    flags = tuple(fill(f, brand=brand, spoof_domain=spoof_domain) for f in scenario.red_flags)
    return GeneratedEmail(
        segment=segment, scenario_id=scenario.id, scenario_name=scenario.name,
        difficulty=scenario.difficulty, pretext=scenario.pretext,
        recipients=[r.email for r in recipients], sender=sender,
        subject=subject, body_text=body_text, body_html=body_html,
        gophish_subject=gophish_subject, gophish_html=gophish_html,
        spoof_domain=spoof_domain, landing_url=preview_url,
        red_flags=flags, teaching=fill(scenario.teaching, brand=brand),
    )


def _builtin_landing(style: str, brand: str, brand_domain: str,
                     emails: list[GeneratedEmail]) -> tuple[str, str]:
    """
    Build the default landing page for the chosen style.

    Args:
        style (str): "login" (realistic login-look, default) or "awareness".
        brand (str): Impersonated brand name.
        brand_domain (str): The legitimate company domain.
        emails (list[GeneratedEmail]): Generated e-mails (for awareness text).
    Returns:
        tuple[str, str]: (landing_html, landing_source).
    """
    if style == "awareness":
        flags = list(dict.fromkeys(flag for e in emails for flag in e.red_flags))
        teachings = list(dict.fromkeys(e.teaching for e in emails if e.teaching))
        return build_awareness_landing(brand, brand_domain, flags, teachings), "awareness"
    return build_login_landing(brand, brand_domain), "login"


def build_campaign(recipients: list[Recipient], *, brand: str, brand_domain: str,
                   spoof_domains: list[str] | None = None, context: str = "",
                   scenario_id: str | None = None, name: str = "",
                   landing_style: str = "login",
                   landing_html: str | None = None, landing_source: str = "",
                   capture_credentials: bool = True, capture_passwords: bool = False,
                   lang: str = "it") -> Campaign:
    """
    Build a complete simulated campaign.

    Args:
        recipients (list[Recipient]): Parsed recipients (at least one).
        brand (str): Impersonated brand / company name.
        brand_domain (str): The legitimate company domain.
        spoof_domains (list[str] | None): Lookalike domains to use as sender /
            link hosts; one is assigned per segment (rotating). When empty, a
            placeholder lookalike is derived from `brand_domain`.
        context (str): Campaign-wide context keyword (e.g. "finance").
        scenario_id (str | None): Force this scenario for everyone.
        name (str): Campaign name (defaults to "<brand> awareness").
        landing_style (str): Default landing page: "login" (realistic, default)
            or "awareness" (educational). Ignored when `landing_html` is given.
        landing_html (str | None): Custom landing-page HTML; when None a
            built-in page for `landing_style` is generated.
        landing_source (str): Description of where the landing came from; filled
            automatically for the built-in pages when left empty.
        capture_credentials (bool): Record submitted data in Gophish (default True).
        capture_passwords (bool): Also store the submitted password (default False).
        lang (str): Content language tag.
    Returns:
        Campaign: The assembled campaign (nothing is sent or launched).
    Raises:
        CampaignError: When `scenario_id` is unknown or recipients is empty.
    """
    if not recipients:
        raise CampaignError("no recipients to build a campaign for")
    if scenario_id and scenario_id not in SCENARIOS_BY_ID:
        known = ", ".join(sorted(SCENARIOS_BY_ID))
        raise CampaignError(f"unknown scenario '{scenario_id}' (choose from: {known})")

    spoofs = [d for d in (spoof_domains or []) if d] or [_default_spoof(brand_domain)]
    segments = _segment_recipients(recipients, context.strip().lower(), scenario_id)

    emails: list[GeneratedEmail] = []
    for index, (segment, people) in enumerate(segments.items()):
        spoof = spoofs[index % len(spoofs)]
        emails.append(_build_email(segment, people, context.strip().lower(),
                                   scenario_id, brand, spoof))

    if landing_html is None:
        landing_html, source = _builtin_landing(landing_style, brand, brand_domain, emails)
        landing_source = landing_source or source
    else:
        landing_source = landing_source or "custom"

    return Campaign(
        name=name or f"{brand} awareness",
        brand=brand, brand_domain=brand_domain,
        spoof_domains=list(dict.fromkeys(e.spoof_domain for e in emails)),
        emails=emails, landing_html=landing_html, landing_source=landing_source,
        capture_credentials=capture_credentials,
        capture_passwords=capture_passwords and capture_credentials,
        recipients_total=len(recipients), lang=lang,
    )
