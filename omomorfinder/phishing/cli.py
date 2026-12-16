"""
The ``omomorfinder campaign`` sub-command.

Builds a *staged* phishing-awareness campaign from an impersonated brand and a
lookalike domain, and prints it (optionally exporting Gophish files and pushing
them to a running Gophish). It can reuse the lookalike domains found by a
previous scan via ``--from-scan results.json`` so the simulated sender and
links use domains that really do resemble the brand.

This sub-command never sends e-mail, never launches a campaign and never
captures any data. ``--push`` stages the template, landing page and target
groups in Gophish so you can review and screenshot them; creating the campaign
(which is what sends) is left to a human, in the Gophish UI, only if the
exercise is authorised.
"""

from __future__ import annotations

import argparse
import glob as _glob
import json
import os
from pathlib import Path
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ..ui.theme import ACCENT, DIM, MUTED, PALETTE
from .campaign import CampaignError, build_campaign
from .gophish import export_gophish
from .models import Campaign, Recipient
from .recipients import RecipientError, parse_recipients, sample_recipients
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
        description="Stage a phishing-awareness campaign on a lookalike domain: generate "
                    "targeted e-mail subjects and bodies, a landing page and Gophish objects, "
                    "and optionally push them to Gophish for review. No e-mail is ever sent, "
                    "no campaign is ever launched and no data is captured.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  omomorfinder campaign --from-scan risultati --push            (newest scan in the dir)\n"
               "  omomorfinder campaign --from-scan risultati --create-campaign (no-send campaign, visitable landing)\n"
               "  omomorfinder campaign --spoof acrne.com --brand-domain acme.com --push\n"
               "  omomorfinder campaign -r people.csv --from-scan risultati --context finance -o out\n"
               "  omomorfinder campaign --spoof acrne.com --brand-domain acme.com --scenario exec-ceo -o out\n"
               "  omomorfinder campaign --check                       (test the Gophish connection)\n"
               "  omomorfinder campaign --list-scenarios\n\n"
               "recipient file (optional): one e-mail per line, or CSV with optional columns\n"
               "  email,first_name,last_name,department,seniority,position\n"
               "  (without -r, a small sample group on example.com is used so the staged\n"
               "   Gophish campaign still has a complete target group to screenshot)\n\n"
               "gophish environment: GOPHISH_URL (default https://localhost:3333), GOPHISH_API_KEY\n"
               "  (Gophish UI → Account Settings). --push talks to that instance; see docs/GOPHISH.md",
    )
    p.add_argument("-r", "--recipients", metavar="FILE",
                   help="file with the recipients (one e-mail per line, or CSV); optional")
    p.add_argument("--brand-domain", metavar="DOMAIN",
                   help="the legitimate company domain (e.g. example.com)")
    p.add_argument("--brand", metavar="NAME", help="company / brand name (default: from the domain)")
    p.add_argument("--spoof", metavar="LIST|@FILE",
                   help="lookalike domain(s) to use as sender/link host (comma list or @file)")
    p.add_argument("--from-scan", metavar="PATH", type=Path,
                   help="reuse brand and lookalike domains from a scan: a JSON file, its directory "
                        "(newest scan used) or a glob, e.g. --from-scan risultati")
    p.add_argument("--context", default="", metavar="KEYWORD",
                   help="campaign context for recipients without a department "
                        "(it, finance, hr, exec, sales, support, developer, generic)")
    p.add_argument("--scenario", metavar="ID", help="force one scenario for everyone (see --list-scenarios)")
    p.add_argument("--landing-style", choices=("login", "awareness"), default="login",
                   help="built-in landing page: 'login' (realistic login-look, default) or "
                        "'awareness' (educational debrief page)")
    p.add_argument("--landing", metavar="FILE", type=Path,
                   help="custom landing-page HTML (overrides --landing-style)")
    p.add_argument("--capture-passwords", action="store_true",
                   help="also store the submitted password in Gophish (opt-in); by default "
                        "credentials are captured but passwords are NOT stored")
    p.add_argument("--no-capture", action="store_true",
                   help="record nothing submitted (awareness-only: 'Submitted Data' stays empty)")
    p.add_argument("--name", metavar="NAME", help="campaign name")
    p.add_argument("--list-scenarios", action="store_true", help="list the available pretexts and exit")
    p.add_argument("-o", "--output", metavar="DIR", type=Path,
                   help="write Gophish files and previews to DIR")
    p.add_argument("--json", action="store_true", help="print the campaign as JSON (no UI)")
    p.add_argument("--no-color", action="store_true", help="disable colours")

    gp = p.add_argument_group("gophish (live integration)")
    gp.add_argument("--gophish-url", metavar="URL",
                    help=f"Gophish admin URL (default: $GOPHISH_URL or {DEFAULT_URL})")
    gp.add_argument("--check", action="store_true",
                    help="only test the Gophish connection (and list sending profiles), then exit")
    gp.add_argument("--push", action="store_true",
                    help="stage the landing page, templates and target groups in Gophish")
    gp.add_argument("--create-campaign", action="store_true",
                    help="also create the campaign using a NON-delivering sending profile: the landing "
                         "page is served and clicks are tracked, but no e-mail can be sent (implies --push)")
    gp.add_argument("--phish-url", metavar="URL",
                    help="base URL of the Gophish phishing server for the landing links "
                         "(default: http://<host of GOPHISH_URL>)")
    gp.add_argument("--verify-tls", action="store_true",
                    help="verify the Gophish TLS certificate (default off: admin cert is self-signed)")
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


def _resolve_scan_path(raw: Path) -> Path:
    """
    Resolve a --from-scan argument to a concrete scan-JSON file.

    Accepts a file, a directory (the newest ``*.json`` in it is used) or a glob
    pattern (the newest match is used). As a convenience, a pattern that does not
    match is retried with dots replaced by underscores in the file name, because
    scans are saved as ``<domain-with-underscores>-<stamp>.json``.

    Args:
        raw (Path): The raw --from-scan value.
    Returns:
        Path: An existing scan-JSON file.
    Raises:
        SystemExit: When nothing matches.
    """
    if raw.is_file():
        return raw
    if raw.is_dir():
        matches = sorted(raw.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if matches:
            return matches[0]
        raise SystemExit(f"--from-scan: no .json scan file found in directory {raw}")
    patterns = [str(raw)]
    # scans sanitise the domain's dots to underscores; retry with that, keeping
    # a trailing ".json" extension intact.
    name = raw.name
    if name.endswith(".json"):
        alt = name[:-5].replace(".", "_") + ".json"
    else:
        alt = name.replace(".", "_")
    if alt != name:
        patterns.append(str(raw.with_name(alt)))
    for pattern in patterns:
        hits = [Path(p) for p in _glob.glob(pattern) if Path(p).is_file()]
        if hits:
            return max(hits, key=lambda p: p.stat().st_mtime)
    raise SystemExit(f"--from-scan: nothing matches {raw}; pass the .json file, its "
                     "directory (newest scan is used) or a glob pattern")


def _load_scan(path: Path) -> dict:
    """
    Load a scan-result JSON (single object or the first of a list).

    Args:
        path (Path): File, directory or glob (see `_resolve_scan_path`).
    Returns:
        dict: The scan-result object.
    Raises:
        SystemExit: When the file is missing or not valid scan JSON.
    """
    path = _resolve_scan_path(path)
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


def _phish_base(args: argparse.Namespace) -> str:
    """
    Resolve the base URL of the Gophish phishing server for landing links.

    Args:
        args (argparse.Namespace): Parsed arguments.
    Returns:
        str: The base URL (default: http://<host of the admin URL>).
    """
    if getattr(args, "phish_url", None):
        return args.phish_url.rstrip("/")
    host = urlparse(_gophish_url(args)).hostname or "localhost"
    return f"http://{host}"


def _landing_link(base: str, campaign_obj: dict) -> str:
    """
    Build a visitable landing-page link from a created campaign's first result.

    Args:
        base (str): Phishing-server base URL.
        campaign_obj (dict): The campaign object returned by Gophish on create.
    Returns:
        str: A ``<base>/?rid=<rid>`` URL, or "" when no result id is available.
    """
    results = campaign_obj.get("results") if isinstance(campaign_obj, dict) else None
    if isinstance(results, list) and results:
        rid = results[0].get("id")
        if rid:
            return f"{base}/?rid={rid}"
    return ""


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
    return 0


def _push_to_gophish(args: argparse.Namespace, campaign: Campaign,
                     recipients: list[Recipient], console: Console) -> int:
    """
    Stage the campaign in Gophish; optionally create a non-delivering campaign.

    Always uploads the landing page, templates and target groups. With
    --create-campaign it also upserts a non-delivering sending profile and
    creates the campaign(s): Gophish then serves the landing page and tracks
    clicks, but no e-mail can be sent. Prints the visitable landing link(s).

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

    create = getattr(args, "create_campaign", False)
    base = _phish_base(args)
    client = _connect(args)
    created: list[tuple[str, str]] = []
    landing_links: list[tuple[str, str]] = []
    try:
        client.upsert("pages", gp.page_payload(campaign))
        created.append(("page", gp.page_name(campaign)))
        for email in campaign.emails:
            client.upsert("templates", gp.template_payload(campaign, email))
            created.append(("template", gp.template_name(campaign, email)))
            client.upsert("groups", gp.group_payload(campaign, email, recipients))
            created.append(("group", gp.group_name(campaign, email)))
        if create:
            client.upsert("smtp", gp.null_sending_profile())
            created.append(("smtp", f"{gp.NO_SEND_SMTP} (non-delivering)"))
            for email in campaign.emails:
                payload = gp.campaign_payload(campaign, email, smtp_name=gp.NO_SEND_SMTP, url=base)
                camp_obj = client.upsert("campaigns", payload)
                created.append(("campaign", payload["name"]))
                link = _landing_link(base, camp_obj)
                if link:
                    landing_links.append((email.segment, link))
    except GophishError as exc:
        raise SystemExit(f"gophish push: {exc}") from exc
    finally:
        client.close()

    console.print()
    console.print(Text.assemble(("  ↳ ", PALETTE[2]), ("staged in Gophish ", MUTED),
                                (_gophish_url(args), f"bold {PALETTE[0]}")))
    for kind, item in created:
        console.print(f"     [{DIM}]{kind:<9}[/] {item}")
    if create:
        console.print(Text.assemble(
            ("  ✓ ", "#2ec4b6"),
            ("campagna creata con profilo che NON consegna: nessuna e-mail parte. ", "bold #2ec4b6"),
            ("La landing page e' servita e i click sono tracciati.", MUTED)))
        if landing_links:
            console.print(f"  [{MUTED}]landing page (apri nel browser):[/]")
            for segment, link in landing_links:
                console.print(Text.assemble(("     ", ""), (f"{segment}  ", MUTED),
                                            (link, f"{ACCENT} underline")))
        else:
            console.print(f"  [{MUTED}]landing page base:[/] [{ACCENT}]{base}[/]  "
                          f"[{DIM}](apri una campagna in Gophish per il link col rid)[/]")
    else:
        console.print(Text.assemble(
            ("  ✓ ", "#2ec4b6"), ("staging completo, nessun invio. ", "bold #2ec4b6"),
            ("Aggiungi --create-campaign per servire la landing e fare le prove.", MUTED)))
    return 0


def _resolve_recipients(args: argparse.Namespace, console: Console) -> list[Recipient]:
    """
    Load the recipient list, or fall back to a sample group.

    Args:
        args (argparse.Namespace): Parsed arguments.
        console (Console): Rich console.
    Returns:
        list[Recipient]: Parsed or sample recipients.
    Raises:
        SystemExit: When the file cannot be read or has no valid address.
    """
    if not args.recipients:
        console.print(f"  [{MUTED}]nessun -r: uso un gruppo campione su example.com "
                      "(sostituiscilo con i destinatari reali autorizzati).[/]")
        return sample_recipients()
    try:
        return parse_recipients(Path(args.recipients).expanduser().read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"--recipients: cannot read {args.recipients}: {exc.strerror}") from exc
    except RecipientError as exc:
        raise SystemExit(f"--recipients: {exc}") from exc


def run_campaign(argv: list[str], console: Console) -> int:
    """
    Parse the campaign arguments and build/print/export/stage the simulation.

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

    scan = _load_scan(args.from_scan) if args.from_scan else None
    brand, brand_domain = _resolve_brand(args, scan)
    spoofs = parse_spoof(args.spoof) + (_spoofs_from_scan(scan) if scan else [])
    recipients = _resolve_recipients(args, console)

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
            landing_style=args.landing_style,
            landing_html=landing_html, landing_source=landing_source or "",
            capture_credentials=not args.no_capture, capture_passwords=args.capture_passwords,
        )
    except CampaignError as exc:
        raise SystemExit(f"campaign: {exc}") from exc

    outputs = export_gophish(campaign, recipients, args.output) if args.output else []

    if args.json:
        from ..models import to_jsonable
        console.print_json(json.dumps(to_jsonable(campaign), ensure_ascii=False))
        return 0

    CampaignRenderer(console).render(campaign, outputs)
    if args.push or args.create_campaign:
        return _push_to_gophish(args, campaign, recipients, console)
    return 0
