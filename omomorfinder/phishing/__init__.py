"""
Phishing-simulation subsystem (educational / security-awareness training).

OmomorFinder finds lookalike domains; this subpackage turns that knowledge
into a *simulated* phishing campaign for internal awareness training: given a
list of recipients and a campaign context it picks a fitting pretext for each
audience segment and generates the e-mail subject and body, a landing page and
Gophish-importable artefacts.

IMPORTANT - this subsystem never sends e-mail. It only generates and shows the
content and writes files you can review and import into Gophish yourself. There
is no SMTP client and no Gophish send call anywhere in this package. It is meant
for authorised internal training, not for attacking third parties.

Modules:
    models.py       dataclasses (Recipient, Scenario, GeneratedEmail, Campaign)
    scenarios.py    the pretext library and the per-segment scenario picker
    recipients.py   parse the recipient list (plain e-mails or CSV)
    campaign.py     build the campaign: segment recipients, fill templates
    landing.py      generate the awareness / lookalike landing page HTML
    gophish.py      build the Gophish payloads; export them as files (no sending)
    gophish_api.py  minimal Gophish REST client to push them to a live instance
    render.py       print the campaign plan in the terminal
    cli.py          the `omomorfinder campaign` sub-command
"""

from .campaign import CampaignError, build_campaign
from .models import Campaign, GeneratedEmail, Recipient, Scenario

__all__ = ["Campaign", "CampaignError", "GeneratedEmail", "Recipient", "Scenario", "build_campaign"]
