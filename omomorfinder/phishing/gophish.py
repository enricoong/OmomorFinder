"""
Export a campaign to Gophish-importable artefacts (no sending).

This writes JSON that mirrors the Gophish REST objects (e-mail templates,
landing page, target groups and campaign definitions) plus human-readable
HTML/text previews and a README. Nothing here contacts Gophish or any mail
server: the files are for you to review and, if you choose, import into your
own authorised Gophish instance.

Note on safety: the landing page is exported with ``capture_credentials`` and
``capture_passwords`` set to false, because an awareness exercise never needs
to store real passwords. The campaign definitions reference a sending profile
named ``CONFIGURE-BEFORE-USE`` that OmomorFinder does not create - you would
have to set one up yourself before any real send, which is outside this tool.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Campaign, Recipient

_SAFE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    """
    Turn a label into a safe file-name slug.

    Args:
        text (str): Arbitrary label (e.g. a segment name).
    Returns:
        str: Lower-case slug with only [a-z0-9-].
    """
    return _SAFE.sub("-", text.lower()).strip("-") or "segment"


def _targets(emails: list[str], recipients: list[Recipient]) -> list[dict[str, str]]:
    """
    Build Gophish target entries for the given addresses.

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


def _readme(campaign: Campaign) -> str:
    """
    Build the README text that accompanies the export.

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
        "To use with your own authorised Gophish instance you must still create a\n"
        "Sending Profile (SMTP) yourself - the campaigns reference one named\n"
        "'CONFIGURE-BEFORE-USE'. OmomorFinder never sends e-mail.\n"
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

    templates: list[dict] = []
    groups: list[dict] = []
    campaigns: list[dict] = []

    for email in campaign.emails:
        slug = _slug(email.segment)
        tpl_name = f"{campaign.name} - {email.segment}"
        grp_name = f"{campaign.name} - {email.segment} targets"
        templates.append({
            "name": tpl_name,
            "subject": email.gophish_subject,
            "html": email.gophish_html,
            "text": email.body_text,
            "attachments": [],
        })
        groups.append({"name": grp_name, "targets": _targets(email.recipients, recipients)})
        campaigns.append({
            "name": tpl_name,
            "template": {"name": tpl_name},
            "page": {"name": f"{campaign.name} - awareness"},
            "smtp": {"name": "CONFIGURE-BEFORE-USE"},
            "url": f"http://{email.spoof_domain}",
            "launch_date": "",
            "groups": [{"name": grp_name}],
        })
        written.append(_write_text(previews / f"{slug}.html", email.body_html))
        written.append(_write_text(previews / f"{slug}.txt",
                                   f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body_text}\n"))

    page = {
        "name": f"{campaign.name} - awareness",
        "html": campaign.landing_html,
        "capture_credentials": False,
        "capture_passwords": False,
        "redirect_url": "",
    }
    written.append(_write(out_dir / "email_templates.json", templates))
    written.append(_write(out_dir / "landing_page.json", page))
    written.append(_write(out_dir / "groups.json", groups))
    written.append(_write(out_dir / "campaigns.json", campaigns))
    written.append(_write_text(out_dir / "landing.html", campaign.landing_html))
    written.append(_write_text(out_dir / "README.txt", _readme(campaign)))
    return written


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
