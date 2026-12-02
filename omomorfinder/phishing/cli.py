"""
The ``omomorfinder campaign`` sub-command.

Builds a *simulated* phishing campaign from a recipient list and prints it (and
optionally exports Gophish artefacts). It can reuse the lookalike domains found
by a previous scan via ``--from-scan results.json`` so the simulated sender and
links use domains that really do resemble the brand. No e-mail is ever sent.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from rich import box
from rich.console import Console
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text

from ..ui.theme import DIM, MUTED, PALETTE
from .campaign import CampaignError, build_campaign
from .gophish import export_gophish
from .models import Campaign, Recipient
from .recipients import RecipientError, parse_recipients
from .render import CampaignRenderer
from .scenarios import SCENARIOS

# Scan categories worth impersonating, best first.
_THREAT_CATS = ("MALICIOUS", "SUSPICIOUS", "PARKED", "REGISTERED")

# Default Gophish admin URL (also in gophish_api.DEFAULT_URL; duplicated here so
# building the parser does not import httpx).
DEFAULT_URL = "https://localhost:3333"


def build_campaign_parser() -> argparse.ArgumentParser:
    """
    Define the options of the `campaign` sub-command.

    Returns:
        argparse.ArgumentParser: Configured parser.
    """
    p = argparse.ArgumentParser(
        prog="omomorfinder campaign",
        description="Simulate a phishing-awareness campaign: generate targeted e-mail "
                    "subjects and bodies, a landing page and Gophish-importable files. "
                    "No e-mail is ever sent.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  omomorfinder campaign -r people.csv --brand-domain example.com\n"
               "  omomorfinder campaign -r people.txt --from-scan scan.json --context finance\n"
               "  omomorfinder campaign -r people.csv --brand-domain example.com --scenario exec-ceo -o out\n"
               "  omomorfinder campaign --check                       (test the Gophish connection)\n"
               "  omomorfinder campaign -r people.csv --from-scan scan.json --push\n"
               "  omomorfinder campaign -r people.csv --from-scan scan.json --push \\\n"
               "                        --launch --smtp-name 'Lab SMTP' --landing-url http://10.0.0.5\n"
               "  omomorfinder campaign --list-scenarios\n\n"
               "recipient file: one e-mail per line, or CSV with optional columns\n"
               "  email,first_name,last_name,department,seniority,position\n\n"
               "gophish environment: GOPHISH_URL (default https://localhost:3333), GOPHISH_API_KEY\n"
               "  (Gophish UI → Account Settings). --push/--launch talk to that instance; see docs/GOPHISH.md",
    )
    p.add_argument("-r", "--recipients", metavar="FILE",
                   help="file with the recipients (one e-mail per line, or CSV)")
    p.add_argument("--brand-domain", metavar="DOMAIN",
                   help="the legitimate company domain (e.g. example.com)")
    p.add_argument("--brand", metavar="NAME", help="company / brand name (default: from the domain)")
    p.add_argument("--spoof", metavar="LIST|@FILE",
                   help="lookalike domain(s) to use as sender/link host (comma list or @file)")
    p.add_argument("--from-scan", metavar="FILE", type=Path,
                   help="reuse brand and lookalike domains from a scan JSON (omomorfinder -o / --json)")
    p.add_argument("--context", default="", metavar="KEYWORD",
                   help="campaign context for recipients without a department "
                        "(it, finance, hr, exec, sales, support, developer, generic)")
    p.add_argument("--scenario", metavar="ID", help="force one scenario for everyone (see --list-scenarios)")
    p.add_argument("--landing", metavar="FILE", type=Path, help="custom landing-page HTML (default: awareness page)")
    p.add_argument("--name", metavar="NAME", help="campaign name")
    p.add_argument("--list-scenarios", action="store_true", help="list the available pretexts and exit")
    p.add_argument("-o", "--output", metavar="DIR", type=Path,
                   help="write Gophish-importable files and previews to DIR")
    p.add_argument("--json", action="store_true", help="print the campaign as JSON (no UI)")
    p.add_argument("--no-color", action="store_true", help="disable colours")

    gp = p.add_argument_group("gophish (live integration)")
    gp.add_argument("--gophish-url", metavar="URL",
                    help=f"Gophish admin URL (default: $GOPHISH_URL or {DEFAULT_URL})")
    gp.add_argument("--check", action="store_true",
                    help="only test the Gophish connection (and list sending profiles), then exit")
    gp.add_argument("--push", action="store_true",
                    help="push the landing page, templates and target groups to Gophish")
    gp.add_argument("--verify-tls", action="store_true",
                    help="verify the Gophish TLS certificate (default off: admin cert is self-signed)")
    gp.add_argument("--landing-url", metavar="URL",
                    help="base URL of the Gophish phishing server victims reach "
                         "(e.g. http://<kali-ip>); default http://<lookalike-domain> per segment")
    gp.add_argument("--smtp-name", metavar="NAME",
                    help="name of an existing Gophish sending profile (required to launch)")
    gp.add_argument("--launch", action="store_true",
                    help="create and LAUNCH the campaigns in Gophish (this SENDS real e-mails); "
                         "implies --push and needs --smtp-name")
    gp.add_argument("-y", "--yes", action="store_true",
                    help="skip the confirmation prompt before launching (sending)")
    return p


def list_scenarios(console: Console) -> int:
    """
    Print the pretext library.

    Args:
        console (Console): Rich console.
    Returns:
        int: Exit code 0.
    """
    table = Table(box=box.SIMPLE_HEAD, header_style=f"bold {PALETTE[1]}", title="Available scenarios",
                  title_justify="left", title_style=f"bold {PALETTE[0]}")
    table.add_column("id", no_wrap=True)
    table.add_column("name")
    table.add_column("audiences", style=MUTED)
    table.add_column("difficulty", no_wrap=True)
    for s in SCENARIOS:
        table.add_row(s.id, s.name, ", ".join(sorted(s.audiences)), s.difficulty)
    console.print(table)
    return 0


def parse_spoof(value: str | None) -> list[str]:
    """
    Parse the --spoof option into a list of domains.

    Args:
        value (str | None): Comma list, or "@path" to a file (one per line).
    Returns:
        list[str]: Lower-cased domains (loose validation: must contain a dot).
    Raises:
        SystemExit: When the file cannot be read.
    """
    if not value:
        return []
    if value.startswith("@"):
        try:
            text = Path(value[1:]).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"--spoof: cannot read {value[1:]}: {exc.strerror}") from exc
        items = [line.split("#", 1)[0].strip() for line in text.splitlines()]
    else:
        items = [part.strip() for part in value.split(",")]
    return [d.lower() for d in items if d and "." in d]


def _load_scan(path: Path) -> dict:
    """
    Load a scan-result JSON (single object or the first of a list).

    Args:
        path (Path): JSON file written by `omomorfinder -o` / `--json`.
    Returns:
        dict: The scan-result object.
    Raises:
        SystemExit: When the file is missing or not valid scan JSON.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"--from-scan: cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--from-scan: {path} is not valid JSON ({exc})") from exc
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict) or "target" not in data:
        raise SystemExit(f"--from-scan: {path} does not look like an OmomorFinder scan result")
    return data


def _spoofs_from_scan(scan: dict, limit: int = 5) -> list[str]:
    """
    Pick the most brand-like lookalike domains from a scan result.

    Registered threats come first (by score), then unregistered homographs.

    Args:
        scan (dict): Parsed scan result.
        limit (int): Maximum domains to return.
    Returns:
        list[str]: Lookalike domains (display form), best first.
    """
    cands = [c for c in scan.get("candidates", []) if isinstance(c, dict)]
    threats = sorted(
        (c for c in cands if c.get("category") in _THREAT_CATS),
        key=lambda c: -int(c.get("score", 0)),
    )
    picked = [c.get("domain", "") for c in threats]
    if not picked:
        free = sorted(
            (c for c in cands if c.get("category") == "AVAILABLE"),
            key=lambda c: (not c.get("homograph"), -float(c.get("lexical", 0))),
        )
        picked = [c.get("domain", "") for c in free]
    return [d for d in dict.fromkeys(picked) if d][:limit]


def _resolve_brand(args: argparse.Namespace, scan: dict | None) -> tuple[str, str]:
    """
    Work out the brand name and legitimate domain from args and scan.

    Args:
        args (argparse.Namespace): Parsed arguments.
        scan (dict | None): Parsed scan result, if --from-scan was used.
    Returns:
        tuple[str, str]: (brand_name, brand_domain).
    Raises:
        SystemExit: When no brand domain can be determined.
    """
    target = (scan or {}).get("target", {}) if scan else {}
    brand_domain = args.brand_domain or target.get("domain") or ""
    if not brand_domain:
        raise SystemExit("campaign: provide --brand-domain or --from-scan to set the impersonated brand")
    label = brand_domain.split(".", 1)[0]
    brand = args.brand or target.get("name") or label.capitalize()
    return brand, brand_domain


def _gophish_url(args: argparse.Namespace) -> str:
    """
    Resolve the Gophish admin URL from the flag, the environment or the default.

    Args:
        args (argparse.Namespace): Parsed arguments.
    Returns:
        str: The admin URL.
    """
    return args.gophish_url or os.environ.get("GOPHISH_URL") or DEFAULT_URL


def _connect(args: argparse.Namespace):
    """
    Build a Gophish client and verify it answers (connectivity + API key).

    Args:
        args (argparse.Namespace): Parsed arguments.
    Returns:
        GophishClient: A connected client (caller must close it).
    Raises:
        SystemExit: When the API key is missing or Gophish is unreachable.
    """
    from .gophish_api import GophishClient, GophishError

    key = os.environ.get("GOPHISH_API_KEY")
    if not key:
        raise SystemExit("gophish: set GOPHISH_API_KEY (Gophish UI → Account Settings) to "
                         "connect; see docs/GOPHISH.md for the full workflow")
    client = GophishClient(_gophish_url(args), key, verify=args.verify_tls)
    try:
        client.ping()
    except GophishError as exc:
        client.close()
        raise SystemExit(f"gophish: {exc}") from exc
    return client


def _gophish_check(args: argparse.Namespace, console: Console) -> int:
    """
    Test the Gophish connection and list the sending profiles, then exit.

    Args:
        args (argparse.Namespace): Parsed arguments.
        console (Console): Rich console.
    Returns:
        int: Exit code 0.
    """
    client = _connect(args)
    try:
        smtp, pages, templates = client.list("smtp"), client.list("pages"), client.list("templates")
    finally:
        client.close()
    console.print(Text.assemble(("  ● ", "#2ec4b6"), ("Gophish reachable at ", MUTED),
                                (_gophish_url(args), f"bold {PALETTE[0]}")))
    console.print(f"  [{MUTED}]sending profiles[/] {len(smtp)}   [{MUTED}]landing pages[/] {len(pages)}"
                  f"   [{MUTED}]templates[/] {len(templates)}")
    for profile in smtp:
        console.print(f"     [{DIM}]SMTP[/] {profile.get('name')}")
    if not smtp:
        console.print("  [bold #ffd000]▲[/] no sending profile yet — create one in Gophish before --launch")
    return 0


def _confirm_launch(args: argparse.Namespace, console: Console, total: int) -> bool:
    """
    Ask for confirmation before sending (unless --yes).

    Args:
        args (argparse.Namespace): Parsed arguments.
        console (Console): Rich console.
        total (int): Number of recipients that would be e-mailed.
    Returns:
        bool: True to proceed with the send.
    """
    if args.yes:
        return True
    if not sys.stdin.isatty():
        return False  # never send unattended without an explicit --yes
    try:
        return Confirm.ask(f"  [bold #ff2e63]?[/] Invio reale a {total} destinatari: confermi?",
                           console=console, default=False)
    except (EOFError, KeyboardInterrupt):
        return False  # no readable answer -> do not send


def _launch(args: argparse.Namespace, campaign: Campaign, client, console: Console) -> int:
    """
    Create and launch the Gophish campaigns (this sends e-mail).

    Args:
        args (argparse.Namespace): Parsed arguments.
        campaign (Campaign): The built campaign.
        client (GophishClient): A connected client.
        console (Console): Rich console.
    Returns:
        int: Exit code 0.
    Raises:
        SystemExit: When no / unknown sending profile is given.
    """
    from . import gophish as gp
    from .gophish_api import GophishError

    if not args.smtp_name:
        raise SystemExit("gophish: --launch needs --smtp-name (an existing Gophish sending profile)")
    if not client.find("smtp", args.smtp_name):
        available = ", ".join(s.get("name", "") for s in client.list("smtp")) or "none"
        raise SystemExit(f"gophish: sending profile '{args.smtp_name}' not found (available: {available})")

    console.print()
    console.print(Text.assemble(
        ("  ⚠  ", "bold #ff2e63"),
        (f"--launch invia DAVVERO e-mail a {campaign.recipients_total} destinatari "
         f"tramite Gophish (profilo '{args.smtp_name}').", "bold #ffd000")))
    if not _confirm_launch(args, console, campaign.recipients_total):
        console.print(f"  [{MUTED}]launch annullato: nessuna e-mail inviata.[/]")
        return 0

    launched: list[str] = []
    for email in campaign.emails:
        url = args.landing_url or f"http://{email.spoof_domain}"
        payload = gp.campaign_payload(campaign, email, smtp_name=args.smtp_name, url=url)
        try:
            client.create("campaigns", payload)
        except GophishError as exc:
            console.print(f"  [#ff2e63]✗[/] {email.segment}: {exc}")
            continue
        launched.append(email.segment)
    console.print(Text.assemble(("  ✓ ", "#2ec4b6"), ("campagne lanciate: ", MUTED),
                                (", ".join(launched) or "nessuna", "bold")))
    return 0


def _push_to_gophish(args: argparse.Namespace, campaign: Campaign,
                     recipients: list[Recipient], console: Console) -> int:
    """
    Push the landing page, templates and groups to Gophish; launch if asked.

    Args:
        args (argparse.Namespace): Parsed arguments.
        campaign (Campaign): The built campaign.
        recipients (list[Recipient]): Recipients (for target names).
        console (Console): Rich console.
    Returns:
        int: Exit code (0 ok).
    Raises:
        SystemExit: On a Gophish error.
    """
    from . import gophish as gp
    from .gophish_api import GophishError

    client = _connect(args)
    created: list[tuple[str, str]] = []
    try:
        client.upsert("pages", gp.page_payload(campaign))
        created.append(("page", gp.page_name(campaign)))
        for email in campaign.emails:
            client.upsert("templates", gp.template_payload(campaign, email))
            created.append(("template", gp.template_name(campaign, email)))
            client.upsert("groups", gp.group_payload(campaign, email, recipients))
            created.append(("group", gp.group_name(campaign, email)))
    except GophishError as exc:
        client.close()
        raise SystemExit(f"gophish push: {exc}") from exc

    console.print()
    console.print(Text.assemble(("  ↳ ", PALETTE[2]), ("pushed to Gophish ", MUTED),
                                (_gophish_url(args), f"bold {PALETTE[0]}")))
    for kind, item in created:
        console.print(f"     [{DIM}]{kind:<9}[/] {item}")

    rc = 0
    try:
        if args.launch:
            rc = _launch(args, campaign, client, console)
        else:
            console.print(f"  [{MUTED}]nessun invio: aggiungi --launch --smtp-name NOME per lanciare.[/]")
    finally:
        client.close()
    return rc


def run_campaign(argv: list[str], console: Console) -> int:
    """
    Parse the campaign arguments and build/print/export the simulation.

    Args:
        argv (list[str]): Arguments after the `campaign` sub-command word.
        console (Console): Rich console.
    Returns:
        int: Process exit code (0 ok, 2 on a user error).
    """
    args = build_campaign_parser().parse_args(argv)
    if args.list_scenarios:
        return list_scenarios(console)
    if args.check:
        return _gophish_check(args, console)
    if not args.recipients:
        build_campaign_parser().print_help()
        return 2

    scan = _load_scan(args.from_scan) if args.from_scan else None
    brand, brand_domain = _resolve_brand(args, scan)
    spoofs = parse_spoof(args.spoof) + (_spoofs_from_scan(scan) if scan else [])

    try:
        recipients: list[Recipient] = parse_recipients(
            Path(args.recipients).expanduser().read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"--recipients: cannot read {args.recipients}: {exc.strerror}") from exc
    except RecipientError as exc:
        raise SystemExit(f"--recipients: {exc}") from exc

    landing_html = landing_source = None
    if args.landing:
        try:
            landing_html = args.landing.expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"--landing: cannot read {args.landing}: {exc.strerror}") from exc
        landing_source = str(args.landing)

    try:
        campaign = build_campaign(
            recipients, brand=brand, brand_domain=brand_domain, spoof_domains=spoofs,
            context=args.context, scenario_id=args.scenario, name=args.name or "",
            landing_html=landing_html, landing_source=landing_source or "builtin",
        )
    except CampaignError as exc:
        raise SystemExit(f"campaign: {exc}") from exc

    outputs = export_gophish(campaign, recipients, args.output) if args.output else []

    if args.json:
        from ..models import to_jsonable
        console.print_json(json.dumps(to_jsonable(campaign), ensure_ascii=False))
        return 0

    CampaignRenderer(console).render(campaign, outputs)
    if args.push or args.launch:
        return _push_to_gophish(args, campaign, recipients, console)
    return 0
