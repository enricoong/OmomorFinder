"""
Data models for the phishing-simulation subsystem.

All models are slotted dataclasses and serialise through the shared
`omomorfinder.models.to_jsonable`, so a campaign can be exported to JSON just
like a scan result.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models import utcnow

# Audience tags a scenario can target. "generic" fits everyone.
AUDIENCES: tuple[str, ...] = (
    "generic", "it", "finance", "hr", "exec", "sales", "support", "developer",
)

# Seniority buckets used to pick BEC-style pretexts for the right people.
SENIORITIES: tuple[str, ...] = ("staff", "manager", "exec")


@dataclass(slots=True)
class Recipient:
    """
    One person a simulated e-mail would be addressed to.

    Attributes:
        email (str): E-mail address (used only to personalise and segment the
            content; it is never contacted).
        first_name (str): Given name, derived from the address when missing.
        last_name (str): Family name, if known.
        department (str): Free-form department/role used for segmentation
            (e.g. "finance", "it", "hr"); empty when unknown.
        seniority (str): One of SENIORITIES; defaults to "staff".
        position (str): Job title, if provided (shown to Gophish).
        locale (str): Preferred language tag for the content (e.g. "it").
    """

    email: str
    first_name: str = ""
    last_name: str = ""
    department: str = ""
    seniority: str = "staff"
    position: str = ""
    locale: str = ""

    @property
    def display_name(self) -> str:
        """
        Human-friendly name for previews.

        Returns:
            str: "First Last", or just the first name, or the address local part.
        """
        full = " ".join(part for part in (self.first_name, self.last_name) if part).strip()
        return full or self.email.split("@", 1)[0]

    @property
    def domain(self) -> str:
        """
        The recipient's e-mail domain.

        Returns:
            str: Part after "@", lower-case (empty if the address is malformed).
        """
        return self.email.split("@", 1)[1].lower() if "@" in self.email else ""


@dataclass(slots=True)
class Scenario:
    """
    A reusable phishing pretext (template), independent of any recipient.

    Templates use `str.format_map` placeholders: ``{brand}``, ``{first_name}``,
    ``{sender_name}``, ``{spoof_domain}``, ``{link}`` and ``{deadline}``.
    Unknown placeholders are left untouched (see `campaign.fill`).

    Attributes:
        id (str): Stable identifier (e.g. "it-password").
        name (str): Short human title shown in the UI.
        pretext (str): One line describing the social-engineering angle.
        audiences (set[str]): Audience tags this scenario fits (see AUDIENCES).
        seniority (set[str]): Seniority buckets it targets (empty = any).
        subject (str): E-mail subject template.
        body (str): Plain-text e-mail body template (becomes HTML too).
        sender_name (str): Display name of the spoofed sender.
        sender_local (str): Local part of the spoofed From address.
        landing (str): Landing-page kind: "login" (credential-harvest look) or
            "document" (fake shared-document gate). In this tool the page never
            captures a real password (capture is always off) and is never
            launched; the kind only shapes the simulated link path.
        difficulty (str): "easy", "medium" or "hard" (how convincing it is).
        red_flags (tuple[str, ...]): The tell-tale signs a trainee should spot.
        teaching (str): The lesson to show on the awareness landing page.
        lang (str): Content language tag (e.g. "it").
    """

    id: str
    name: str
    pretext: str
    audiences: set[str]
    subject: str
    body: str
    sender_name: str
    sender_local: str
    landing: str = "login"
    difficulty: str = "medium"
    seniority: set[str] = field(default_factory=set)
    red_flags: tuple[str, ...] = ()
    teaching: str = ""
    lang: str = "it"

    def fits(self, recipient: Recipient, context: str) -> int:
        """
        Score how well this scenario fits a recipient and the campaign context.

        Args:
            recipient (Recipient): The person being targeted.
            context (str): Campaign-wide context keyword (may be empty).
        Returns:
            int: Higher is a better match (0 means generic-only fit).
        """
        score = 0
        dept = (recipient.department or context or "").lower()
        if dept and dept in self.audiences:
            score += 5
        if context and context.lower() in self.audiences:
            score += 2
        if self.seniority and recipient.seniority in self.seniority:
            score += 3
        if "generic" in self.audiences:
            score += 1
        return score


@dataclass(slots=True)
class GeneratedEmail:
    """
    The simulated e-mail generated for one audience segment.

    Attributes:
        segment (str): Segment label (e.g. "finance", "it", "everyone").
        scenario_id (str): Source scenario id.
        scenario_name (str): Source scenario title.
        difficulty (str): Scenario difficulty.
        pretext (str): The social-engineering angle.
        recipients (list[str]): Addresses in this segment (shown, never mailed).
        sender (str): Spoofed From header ("Name <local@spoof_domain>").
        subject (str): Final subject (preview, with a sample name filled in).
        body_text (str): Final plain-text body (preview).
        body_html (str): Final HTML body (preview).
        gophish_subject (str): Subject with Gophish variables ({{.FirstName}} …).
        gophish_html (str): HTML body with Gophish variables and {{.URL}}.
        spoof_domain (str): Lookalike domain used as sender / link host.
        landing_url (str): The simulated link shown in the body.
        red_flags (tuple[str, ...]): Tell-tale signs for the trainee.
        teaching (str): Awareness lesson for this scenario.
    """

    segment: str
    scenario_id: str
    scenario_name: str
    difficulty: str
    pretext: str
    recipients: list[str]
    sender: str
    subject: str
    body_text: str
    body_html: str
    gophish_subject: str
    gophish_html: str
    spoof_domain: str
    landing_url: str
    red_flags: tuple[str, ...] = ()
    teaching: str = ""


@dataclass(slots=True)
class Campaign:
    """
    A complete simulated campaign: one generated e-mail per audience segment.

    Attributes:
        name (str): Campaign name.
        brand (str): Impersonated brand / company name.
        brand_domain (str): The legitimate company domain.
        spoof_domains (list[str]): Lookalike domains used in the simulation.
        emails (list[GeneratedEmail]): Generated content, one per segment.
        landing_html (str): The landing-page HTML (login-look or awareness).
        landing_source (str): Where the landing came from ("login", "awareness"
            or a file path for a custom page).
        capture_credentials (bool): Whether the Gophish landing page records
            submitted data (who submitted + non-password fields). Default True.
        capture_passwords (bool): Whether the submitted password is also stored.
            Default False (opt-in); requires capture_credentials.
        recipients_total (int): How many people the campaign would cover.
        lang (str): Content language tag.
        created (str): ISO timestamp.
        disclaimer (str): The simulation-only notice carried into every export.
    """

    name: str
    brand: str
    brand_domain: str
    spoof_domains: list[str]
    emails: list[GeneratedEmail]
    landing_html: str = ""
    landing_source: str = "login"
    capture_credentials: bool = True
    capture_passwords: bool = False
    recipients_total: int = 0
    lang: str = "it"
    created: str = field(default_factory=lambda: utcnow().isoformat())
    disclaimer: str = (
        "SIMULATION ONLY - generated by OmomorFinder for authorised internal "
        "security-awareness training. No e-mail is ever delivered (campaigns, when "
        "created, use a non-delivering sending profile). Submitted data may be "
        "captured for training metrics; passwords only with --capture-passwords."
    )
