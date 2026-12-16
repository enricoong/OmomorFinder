"""
Phishing-simulation subsystem (educational / security-awareness training).

OmomorFinder finds lookalike domains; this subpackage turns that knowledge
into a *staged* phishing campaign for internal awareness training: given an
impersonated brand, a lookalike domain and (optionally) a recipient list, it
picks a fitting pretext per audience segment, generates the e-mail subject and
body, a landing page and Gophish objects, and can push them to a running
Gophish so the campaign can be reviewed and screenshotted.

IMPORTANT - this subsystem never delivers e-mail and never captures any data:

* there is no SMTP client anywhere in this package;
* it can create a Gophish campaign (so the landing page is served and clicks are
  tracked for realistic testing), but only together with a *non-delivering*
  sending profile - a dead local SMTP host - so no message can leave the machine;
* the landing page object always has credential/password capture off.

It is meant to prepare an authorised internal exercise and produce evidence for
whoever decides whether to run the real campaign - not to attack third parties.

Modules:
    models.py       dataclasses (Recipient, Scenario, GeneratedEmail, Campaign)
    scenarios.py    the pretext library and the per-segment scenario picker
    recipients.py   parse the recipient list (plain e-mails or CSV); sample set
    campaign.py     build the campaign: segment recipients, fill templates
    landing.py      generate the login-look or awareness landing page HTML
    gophish.py      build the Gophish payloads; export them as files
    gophish_api.py  minimal Gophish REST client to stage them (never launches)
    render.py       print the campaign plan in the terminal
    cli.py          the `omomorfinder campaign` sub-command
"""

from .campaign import CampaignError, build_campaign
from .models import Campaign, GeneratedEmail, Recipient, Scenario

__all__ = ["Campaign", "CampaignError", "GeneratedEmail", "Recipient", "Scenario", "build_campaign"]
