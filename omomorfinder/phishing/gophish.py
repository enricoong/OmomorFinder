"""
Gophish payload builders, file export and live push helpers.

The functions here build the JSON objects that mirror the Gophish REST API
(e-mail templates, landing page, target groups and campaign definitions). They
are used both by `export_gophish` (write the objects to files you can import by
hand) and by `omomorfinder.phishing.gophish_api` (push them to a running
Gophish over its API). Keeping the payloads in one place means the files you
review are exactly what gets pushed.

Naming is deterministic so a campaign object can reference its template, page
and group by name:

    page     "<campaign> - awareness"
    template "<campaign> - <segment>"
    group    "<campaign> - <segment> targets"
    campaign "<campaign> - <segment>"

Safety: the landing page is always built with ``capture_credentials`` and
``capture_passwords`` set to false - an awareness exercise never needs to store
a real password. Nothing in this module sends e-mail.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Campaign, GeneratedEmail, Recipient

_SAFE = re.compile(r"[^a-z0-9]+")

# Sending-profile name used in the exported (file) campaign definitions; the
# user must create a real one in Gophish before any send.
PLACEHOLDER_SMTP = "CONFIGURE-BEFORE-USE"


def _slug(text: str) -> str:
    """
    Turn a label into a safe file-name slug.

    Args:
        text (str): Arbitrary label (e.g. a segment name).
    Returns:
        str: Lower-case slug with only [a-z0-9-].
    """
    return _SAFE.sub("-", text.lower()).strip("-") or "segment"


def page_name(campaign: Campaign) -> str:
    """
    Gophish landing-page name for a campaign.

    Args:
        campaign (Campaign): The campaign.
    Returns:
        str: The landing-page name.
    """
    return f"{campaign.name} - awareness"


def template_name(campaign: Campaign, email: GeneratedEmail) -> str:
    """
    Gophish e-mail-template name for one segment.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's e-mail.
    Returns:
        str: The template name.
    """
    return f"{campaign.name} - {email.segment}"


def group_name(campaign: Campaign, email: GeneratedEmail) -> str:
    """
    Gophish target-group name for one segment.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's e-mail.
    Returns:
        str: The group name.
    """
    return f"{campaign.name} - {email.segment} targets"


def gophish_targets(emails: list[str], recipients: list[Recipient]) -> list[dict[str, str]]:
    """
    Build Gophish target entries for a segment's addresses.

    Args:
        emails (list[str]): Addresses in this segment.
        recipients (list[Recipient]): All recipients (for names/positions).
    Returns:
        list[dict[str, str]]: Gophish target dicts.
    """
    by_email = {r.email.lower(): r for r in recipients}
    targets: list[dict[str, str]] = []
    for email in emails:
        r = by_email.get(email.lower())
        targets.append({
            "email": email,
            "first_name": r.first_name if r else "",
            "last_name": r.last_name if r else "",
            "position": r.position if r else "",
        })
    return targets


def template_payload(campaign: Campaign, email: GeneratedEmail) -> dict:
    """
    Build the Gophish e-mail-template object for one segment.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's generated e-mail.
    Returns:
        dict: A Gophish `/api/templates/` object.
    """
    return {
        "name": template_name(campaign, email),
        "subject": email.gophish_subject,
        "html": email.gophish_html,
        "text": email.body_text,
        "attachments": [],
    }


def page_payload(campaign: Campaign) -> dict:
    """
    Build the Gophish landing-page object (no credential capture).

    Args:
        campaign (Campaign): The campaign.
    Returns:
        dict: A Gophish `/api/pages/` object.
    """
    return {
        "name": page_name(campaign),
        "html": campaign.landing_html,
        "capture_credentials": False,
        "capture_passwords": False,
        "redirect_url": "",
    }


def group_payload(campaign: Campaign, email: GeneratedEmail,
                  recipients: list[Recipient]) -> dict:
    """
    Build the Gophish target-group object for one segment.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's e-mail.
        recipients (list[Recipient]): All recipients (for names).
    Returns:
        dict: A Gophish `/api/groups/` object.
    """
    return {"name": group_name(campaign, email),
            "targets": gophish_targets(email.recipients, recipients)}


def campaign_payload(campaign: Campaign, email: GeneratedEmail, *, smtp_name: str,
                     url: str, launch_date: str = "") -> dict:
    """
    Build the Gophish campaign object for one segment.

    Creating this object via the API *launches* the campaign (Gophish sends the
    e-mails), so it is only ever posted on an explicit, confirmed request.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's e-mail.
        smtp_name (str): Name of the Gophish sending profile (SMTP) to use.
        url (str): Base URL where the phishing server is reachable by victims
            (e.g. "http://192.0.2.10" or "http://lookalike.example").
        launch_date (str): ISO launch time; empty means immediately.
    Returns:
        dict: A Gophish `/api/campaigns/` object.
    """
    return {
        "name": template_name(campaign, email),
        "template": {"name": template_name(campaign, email)},
        "page": {"name": page_name(campaign)},
        "smtp": {"name": smtp_name},
        "url": url,
        "launch_date": launch_date,
        "groups": [{"name": group_name(campaign, email)}],
    }


def _write(path: Path, data: object) -> str:
    """
    Write a JSON file with UTF-8 and LF newlines.

    Args:
        path (Path): Destination file.
        data (object): JSON-serialisable content.
    Returns:
        str: The path, as a string.
    """
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")
    return str(path)


def _write_text(path: Path, text: str) -> str:
    """
    Write a UTF-8 text/HTML file with LF newlines.

    Args:
        path (Path): Destination file.
        text (str): Contents.
    Returns:
        str: The path, as a string.
    """
    path.write_text(text, encoding="utf-8", newline="\n")
    return str(path)


def _readme(campaign: Campaign) -> str:
    """
    Build the README text that accompanies the file export.

    Args:
        campaign (Campaign): The campaign.
    Returns:
        str: README contents.
    """
    return (
        f"OmomorFinder - phishing simulation export\n"
        f"Campaign: {campaign.name}\n"
        f"Brand impersonated: {campaign.brand} ({campaign.brand_domain})\n"
        f"Lookalike domains used: {', '.join(campaign.spoof_domains)}\n"
        f"Created: {campaign.created}\n\n"
        f"{campaign.disclaimer}\n\n"
        "Files:\n"
        "  email_templates.json  one Gophish e-mail template per segment\n"
        "  landing_page.json     the awareness landing page (no credential capture)\n"
        "  groups.json           one target group per segment\n"
        "  campaigns.json        campaign definitions linking template+page+group\n"
        "  previews/             the e-mail bodies as .html and .txt for review\n"
        "  landing.html          the landing page, standalone\n\n"
        "You can import these by hand in Gophish, or let OmomorFinder push them for\n"
        f"you with 'omomorfinder campaign ... --push'. The campaigns reference a sending\n"
        f"profile named '{PLACEHOLDER_SMTP}': create a real SMTP profile in Gophish\n"
        "before launching. OmomorFinder never sends e-mail itself.\n"
    )


def export_gophish(campaign: Campaign, recipients: list[Recipient], out_dir: Path) -> list[str]:
    """
    Write all Gophish artefacts and previews for a campaign.

    Args:
        campaign (Campaign): The built campaign.
        recipients (list[Recipient]): Recipients (for target names).
        out_dir (Path): Directory to write into (created if missing).
    Returns:
        list[str]: Paths of every file written, in a stable order.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    previews = out_dir / "previews"
    previews.mkdir(exist_ok=True)
    written: list[str] = []

    templates = [template_payload(campaign, e) for e in campaign.emails]
    groups = [group_payload(campaign, e, recipients) for e in campaign.emails]
    campaigns = [campaign_payload(campaign, e, smtp_name=PLACEHOLDER_SMTP,
                                  url=f"http://{e.spoof_domain}") for e in campaign.emails]

    for email in campaign.emails:
        slug = _slug(email.segment)
        written.append(_write_text(previews / f"{slug}.html", email.body_html))
        written.append(_write_text(previews / f"{slug}.txt",
                                   f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body_text}\n"))

    written.append(_write(out_dir / "email_templates.json", templates))
    written.append(_write(out_dir / "landing_page.json", page_payload(campaign)))
    written.append(_write(out_dir / "groups.json", groups))
    written.append(_write(out_dir / "campaigns.json", campaigns))
    written.append(_write_text(out_dir / "landing.html", campaign.landing_html))
    written.append(_write_text(out_dir / "README.txt", _readme(campaign)))
    return written
