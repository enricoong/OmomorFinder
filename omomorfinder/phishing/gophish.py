"""
Gophish payload builders and local file export.

The functions here build the JSON objects that mirror the Gophish REST API
(e-mail templates, the landing page and target groups). They are used both by
`export_gophish` (write the objects to files you can import by hand) and by the
CLI's push step (`omomorfinder.phishing.gophish_api`), which stages them in a
running Gophish. Keeping the payloads in one place means the files you review
are exactly what gets pushed.

Naming is deterministic so each object can be found again by name:

    page     "<campaign> - landing"
    template "<campaign> - <segment>"
    group    "<campaign> - <segment> targets"

Safety:
    * `page_payload` follows the campaign's capture settings: credentials are
      recorded by default (so training metrics work) but the password is stored
      only when the operator opts in with ``--capture-passwords``.
    * `campaign_payload` exists only to document the intended campaign in the
      exported ``campaign.json``. It is **never** sent to Gophish by this tool
      (the REST client has no campaigns path): creating a campaign object is
      what makes Gophish send e-mail, and that step is left to a human, in the
      Gophish UI, only if the exercise is authorised.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Campaign, GeneratedEmail, Recipient

_SAFE = re.compile(r"[^a-z0-9]+")

# Sending-profile name used in the documentation campaign.json; a human must
# create a real sending profile in Gophish before any (manual) launch.
PLACEHOLDER_SMTP = "CONFIGURE-BEFORE-USE"

# Name of the auto-created non-delivering sending profile used by --create-campaign.
NO_SEND_SMTP = "OmomorFinder - no-send (lab)"


def null_sending_profile(name: str = NO_SEND_SMTP) -> dict:
    """
    Build a Gophish sending profile that cannot deliver any e-mail.

    It points at a dead local SMTP endpoint (127.0.0.1:1): Gophish accepts it and
    will create a campaign (so the landing page is served and clicks are tracked),
    but every send attempt fails immediately and nothing can leave the machine.

    Args:
        name (str): Profile name.
    Returns:
        dict: A Gophish `/api/smtp/` object.
    """
    return {
        "name": name,
        "interface_type": "SMTP",
        "host": "127.0.0.1:1",
        "from_address": "no-reply@invalid.test",
        "ignore_cert_errors": True,
        "username": "",
        "password": "",
        "headers": [],
    }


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
    return f"{campaign.name} - landing"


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
    Build the Gophish landing-page object.

    Capture follows the campaign: `capture_credentials` records who submitted and
    the non-password fields (default on, so Gophish's "Submitted Data" populates),
    `capture_passwords` also stores the typed password (opt-in, default off).

    Args:
        campaign (Campaign): The campaign.
    Returns:
        dict: A Gophish `/api/pages/` object.
    """
    return {
        "name": page_name(campaign),
        "html": campaign.landing_html,
        "capture_credentials": campaign.capture_credentials,
        "capture_passwords": campaign.capture_passwords,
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


def campaign_payload(campaign: Campaign, email: GeneratedEmail, *,
                     smtp_name: str = PLACEHOLDER_SMTP, url: str = "") -> dict:
    """
    Build a Gophish campaign object.

    Used two ways: written to ``campaign.json`` as documentation of the intended
    campaign (with the ``PLACEHOLDER_SMTP`` name), and posted to Gophish by
    ``--create-campaign`` paired with the non-delivering `null_sending_profile`
    so the landing page is served without any e-mail being delivered.

    Args:
        campaign (Campaign): The campaign.
        email (GeneratedEmail): The segment's e-mail.
        smtp_name (str): Sending-profile name (the no-send profile when created).
        url (str): Base URL of the phishing server victims would reach; empty
            means "the lookalike domain", filled per segment by the exporter.
    Returns:
        dict: A Gophish `/api/campaigns/` object.
    """
    # launch_date is intentionally omitted: Gophish rejects an empty string
    # ("Invalid JSON structure") and treats a missing launch_date as "now", which
    # is what we want (the campaign activates so the landing is served; with the
    # non-delivering sending profile nothing is actually sent).
    return {
        "name": template_name(campaign, email),
        "template": {"name": template_name(campaign, email)},
        "page": {"name": page_name(campaign)},
        "smtp": {"name": smtp_name},
        "url": url or f"http://{email.spoof_domain}",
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
        f"OmomorFinder - phishing simulation export (preview only)\n"
        f"Campaign: {campaign.name}\n"
        f"Brand impersonated: {campaign.brand} ({campaign.brand_domain})\n"
        f"Lookalike domains used: {', '.join(campaign.spoof_domains)}\n"
        f"Created: {campaign.created}\n\n"
        f"{campaign.disclaimer}\n\n"
        "Files:\n"
        "  email_templates.json  one Gophish e-mail template per segment\n"
        "  landing_page.json     the landing page object (capture follows your flags)\n"
        "  groups.json           one target group per segment\n"
        "  campaign.json         DOCUMENTATION ONLY - the intended campaign linking\n"
        "                        template+page+group. NOT pushed. Creating a campaign\n"
        "                        in Gophish is what SENDS e-mail; do it by hand in the\n"
        "                        Gophish UI only if the exercise is authorised.\n"
        "  previews/             the e-mail bodies as .html and .txt for review\n"
        "  landing.html          the landing page, standalone\n\n"
        "Stage the template, landing page and groups in a running Gophish with\n"
        "'omomorfinder campaign ... --push'; add --create-campaign to also create the\n"
        "campaign, bound to a non-delivering sending profile, so the landing page is\n"
        "served for testing. No e-mail is ever delivered. The documentation campaign.json\n"
        f"references a placeholder sending profile named '{PLACEHOLDER_SMTP}'.\n"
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
    campaigns = [campaign_payload(campaign, e) for e in campaign.emails]

    for email in campaign.emails:
        slug = _slug(email.segment)
        written.append(_write_text(previews / f"{slug}.html", email.body_html))
        written.append(_write_text(previews / f"{slug}.txt",
                                   f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body_text}\n"))

    written.append(_write(out_dir / "email_templates.json", templates))
    written.append(_write(out_dir / "landing_page.json", page_payload(campaign)))
    written.append(_write(out_dir / "groups.json", groups))
    written.append(_write(out_dir / "campaign.json", campaigns))
    written.append(_write_text(out_dir / "landing.html", campaign.landing_html))
    written.append(_write_text(out_dir / "README.txt", _readme(campaign)))
    return written
