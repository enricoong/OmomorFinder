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
from pathlib import Path

from rich import box
from rich.console import Console
from rich.table import Table

from ..ui.theme import MUTED, PALETTE
from .campaign import CampaignError, build_campaign
from .gophish import export_gophish
from .models import Recipient
from .recipients import RecipientError, parse_recipients
from .render import CampaignRenderer
from .scenarios import SCENARIOS

# Scan categories worth impersonating, best first.
_THREAT_CATS = ("MALICIOUS", "SUSPICIOUS", "PARKED", "REGISTERED")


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
               "  omomorfinder campaign --list-scenarios\n\n"
               "recipient file: one e-mail per line, or CSV with optional columns\n"
               "  email,first_name,last_name,department,seniority,position",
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
    else:
        CampaignRenderer(console).render(campaign, outputs)
    return 0
