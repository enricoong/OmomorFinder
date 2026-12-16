"""
Command-line entry point.

Parses arguments (the target must be a *domain*, validated before anything
starts), builds `Settings`, runs the `Scanner` inside the live terminal UI,
renders the results and optionally exports them. Also provides maintenance
commands (`--setup`, `--clear-cache`).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import subprocess
import sys
from pathlib import Path

import idna
from rich.console import Console
from rich.logging import RichHandler
from rich.prompt import Confirm

from . import __app_name__, __version__
from .cache import Cache
from .config import CACHE_DIR, DATA_DIR, SKIPPABLE, Settings, load_dotenv_files
from .generator import DomainGenerator
from .models import to_jsonable
from .pipeline import InputError, Scanner, ScanResult, validate_domain
from .report import export
from .ui import LiveReporter, ResultRenderer, SilentReporter

EXAMPLES = """
examples:
  omomorfinder example.com
  omomorfinder example.it --deep --detail 10
  omomorfinder example.com --fast --tlds all
  omomorfinder example.com --all -o results        (every domain + JSON/CSV/Markdown report)
  omomorfinder example.com --skip vt               (no VirusTotal even with the key: faster)
  omomorfinder example.com example.it -f more.txt  (several domains, one after the other)
  omomorfinder example.com --proxy socks5://127.0.0.1:9050 --resolvers 1.1.1.1,9.9.9.9
  omomorfinder --setup
  omomorfinder campaign --from-scan results/example.com-*.json --push   (stage a Gophish awareness campaign)

the target is a domain (example.com, exämple.de), not a URL.
run 'omomorfinder campaign -h' for the phishing-awareness simulation sub-command (no e-mail is ever sent).
api keys (environment or .env in the current dir / ~/.config/omomorfinder/.env):
  VT_API_KEY, ABUSEIPDB_API_KEY, URLSCAN_API_KEY, VT_RATE_PER_MIN (default 4)
"""


def domain_arg(value: str) -> str:
    """
    argparse type: accept only syntactically valid domains.

    Args:
        value (str): Raw command-line value.
    Returns:
        str: Normalised domain.
    Raises:
        argparse.ArgumentTypeError: With the validation message.
    """
    try:
        return validate_domain(value)
    except InputError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def parse_skip(value: str | None) -> set[str]:
    """
    Parse the --skip option.

    Args:
        value (str | None): Comma separated service names.
    Returns:
        set[str]: Services to skip (keys of `SKIPPABLE`).
    Raises:
        SystemExit: On an unknown service name.
    """
    wanted = {part.strip().lower() for part in (value or "").split(",") if part.strip()}
    aliases = {"virustotal": "vt", "abuse": "abuseipdb", "crtsh": "ct", "crt.sh": "ct"}
    wanted = {aliases.get(w, w) for w in wanted}
    unknown = wanted - set(SKIPPABLE)
    if unknown:
        raise SystemExit(f"--skip: unknown service(s) {', '.join(sorted(unknown))} "
                         f"(choose from: {', '.join(SKIPPABLE)})")
    return wanted


def parse_trusted(value: str | None) -> list[str]:
    """
    Parse the --trusted option into ASCII domains.

    Args:
        value (str | None): Comma separated domains, or "@path" to a file
            with one domain per line ("#" starts a comment).
    Returns:
        list[str]: Validated ASCII (punycode) domains.
    Raises:
        SystemExit: When the file is missing or an entry is not a domain.
    """
    if not value:
        return []
    if value.startswith("@"):
        try:
            text = Path(value[1:]).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"--trusted: cannot read {value[1:]}: {exc.strerror}") from exc
        items = [line.split("#", 1)[0].strip() for line in text.splitlines()]
    else:
        items = [part.strip() for part in value.split(",")]
    domains: list[str] = []
    for item in filter(None, items):
        try:
            domains.append(idna.encode(validate_domain(item), uts46=True).decode("ascii"))
        except (InputError, idna.IDNAError, UnicodeError) as exc:
            raise SystemExit(f"--trusted: '{item}' is not a valid domain ({exc})") from exc
    return domains


def build_parser() -> argparse.ArgumentParser:
    """
    Define every command-line option.

    Returns:
        argparse.ArgumentParser: Configured parser.
    """
    p = argparse.ArgumentParser(
        prog="omomorfinder",
        description=f"{__app_name__} {__version__} - find homomorphic / lookalike domains of a company "
                    "and rate how dangerous each one is (phishing, spoofing, competitors), explaining why.",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="*", type=domain_arg,
                   help="company domain(s), e.g. example.com (not a URL); several are scanned one after the other")
    p.add_argument("-f", "--file", metavar="FILE",
                   help="also scan the domains listed in FILE (one per line, '#' starts a comment)")

    prof = p.add_argument_group("profile")
    mx = prof.add_mutually_exclusive_group()
    mx.add_argument("--fast", action="store_true", help="generation + DNS + lexical scoring only")
    mx.add_argument("--deep", action="store_true",
                    help="add screenshots, ORB logo matching, embeddings, per-domain CT, urlscan")

    gen = p.add_argument_group("generation")
    gen.add_argument("--tlds", default="popular", metavar="MODE",
                     help="TLD swap pool: 'popular' (default), 'all' (IANA list) or a list 'com,net,shop'")
    gen.add_argument("--keyboard", choices=("qwerty", "qwertz", "azerty"), default="qwerty",
                     help="keyboard layout for typo generation (default qwerty, also valid for Italian)")
    gen.add_argument("--fuzzers", metavar="LIST",
                     help="comma separated subset of: " + ", ".join(DomainGenerator.FUZZERS))
    gen.add_argument("--dictionary", type=Path, metavar="FILE", help="extra combosquatting words (one per line)")
    gen.add_argument("--mixed-script", action="store_true",
                     help="also generate mixed-script IDN labels (rarely registrable)")
    gen.add_argument("--trusted", metavar="LIST|@FILE",
                     help="domains you know belong to the brand (e.g. lavazza.it,lavazzausa.com or "
                          "@owned.txt): classified as owned, never as threats")

    net = p.add_argument_group("network & politeness")
    net.add_argument("--resolvers", metavar="IPS", help="custom DNS resolvers, e.g. 1.1.1.1,9.9.9.9")
    net.add_argument("--dns-concurrency", type=int, default=150, metavar="N", help="parallel DNS queries (150)")
    net.add_argument("--http-concurrency", type=int, default=16, metavar="N", help="parallel site analyses (16)")
    net.add_argument("--timeout", type=float, default=12.0, metavar="SEC", help="HTTP timeout (12)")
    net.add_argument("--proxy", metavar="URL", help="HTTP/SOCKS proxy for web requests (Tor, Burp)")
    net.add_argument("--user-agent", metavar="UA", help="override the User-Agent header")
    net.add_argument("--no-ct", action="store_true", help="skip Certificate Transparency (same as --skip ct)")
    net.add_argument("--skip", metavar="LIST",
                     help="external services not to contact, even with an API key: "
                          + ", ".join(SKIPPABLE) + " (e.g. --skip vt for a much faster scan)")
    net.add_argument("--vt-limit", type=int, default=25, metavar="N", help="max domains sent to VirusTotal (25)")
    net.add_argument("--abuse-limit", type=int, default=80, metavar="N", help="max IPs sent to AbuseIPDB (80)")
    net.add_argument("--whois-limit", type=int, default=40, metavar="N",
                     help="max uncached queries per port-43 WHOIS server, most relevant first (40)")
    net.add_argument("--wait-limit", type=float, default=None, metavar="SEC",
                     help="time budget for external reputation lookups (VirusTotal/AbuseIPDB): "
                          "when exceeded they stop and the scan continues (default 300)")
    net.add_argument("--disable-wait-limit", action="store_true",
                     help="no time budget: let VirusTotal/AbuseIPDB run as long as they need")
    net.add_argument("--no-cache", action="store_true", help="ignore cached answers (they are still refreshed)")

    out = p.add_argument_group("output")
    out.add_argument("--top", type=int, default=30, metavar="N", help="rows of the threats table (30)")
    out.add_argument("--available", type=int, default=10, metavar="N",
                     help="rows of the unregistered-lookalikes table (10, 0 hides it)")
    out.add_argument("--all", action="store_true", help="show every analysed domain (ignores --top/--available)")
    out.add_argument("--min-score", type=int, default=0, metavar="N", help="hide registered rows below this score")
    out.add_argument("--detail", type=int, default=5, metavar="N", help="detail cards for the top N threats (5)")
    out.add_argument("--no-activity", action="store_true", help="hide the live commands panel")
    out.add_argument("-o", "--output", type=Path, default=None, metavar="DIR",
                     help="also save the results to DIR: JSON, CSV and a detailed Markdown report "
                          "(nothing is written without it)")
    out.add_argument("--format", default="json,csv,md", metavar="LIST",
                     help="export formats used with -o: json, csv, md (detailed report); default all three")
    out.add_argument("--json", action="store_true", help="print the JSON result on stdout (no UI)")
    out.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    out.add_argument("--no-color", action="store_true", help="disable colours")
    out.add_argument("-v", "--verbose", action="store_true", help="debug logging")

    maint = p.add_argument_group("maintenance")
    maint.add_argument("--setup", action="store_true",
                       help="download datasets (and, if installed, Chromium and the NLP model), then exit")
    maint.add_argument("-y", "--yes", action="store_true", help="answer yes to every --setup question")
    maint.add_argument("--clear-cache", action="store_true", help="delete the HTTP/DNS cache and exit")
    p.add_argument("-V", "--version", action="version", version=f"{__app_name__} {__version__}")
    return p


def settings_from_args(args: argparse.Namespace) -> Settings:
    """
    Translate parsed arguments into a `Settings` object.

    Args:
        args (argparse.Namespace): Parsed arguments.
    Returns:
        Settings: Ready-to-use configuration (API keys loaded).
    """
    s = Settings()
    s.profile = "fast" if args.fast else "deep" if args.deep else "standard"
    s.tld_mode = args.tlds
    s.keyboard = args.keyboard
    if args.fuzzers:
        wanted = {f.strip() for f in args.fuzzers.split(",") if f.strip()}
        unknown = wanted - set(DomainGenerator.FUZZERS)
        if unknown:
            raise SystemExit(f"unknown fuzzer(s): {', '.join(sorted(unknown))}")
        s.fuzzers = wanted
    if args.dictionary:
        s.extra_words = [w.strip().lower() for w in args.dictionary.read_text(encoding="utf-8").splitlines()
                         if w.strip() and not w.startswith("#")]
    s.include_mixed_script = args.mixed_script
    s.trusted = parse_trusted(args.trusted)
    s.resolvers = [r.strip() for r in (args.resolvers or "").split(",") if r.strip()]
    s.dns_concurrency = max(1, args.dns_concurrency)
    s.http_concurrency = max(1, args.http_concurrency)
    s.http_timeout = args.timeout
    s.proxy = args.proxy
    if args.user_agent:
        s.user_agent = args.user_agent
    s.skip = parse_skip(args.skip)
    if args.no_ct:
        s.skip.add("ct")
    s.ct_enabled = "ct" not in s.skip
    s.vt_limit = max(0, args.vt_limit)
    s.abuse_limit = max(0, args.abuse_limit)
    # --skip whois: cached answers are still used, no new port-43 query
    s.whois_limit = 0 if "whois" in s.skip else max(0, args.whois_limit)
    if args.disable_wait_limit:
        s.wait_limit_enabled = False
    elif args.wait_limit is not None:
        s.wait_limit = max(0.0, args.wait_limit)
    s.use_cache = not args.no_cache
    s.load_api_keys()
    s.build_rate_rules()
    return s


def ask(console: Console, question: str, assume_yes: bool, default: bool = True) -> bool:
    """
    Yes/no confirmation (skipped with --yes or when stdin is not a TTY).

    Args:
        console (Console): Rich console.
        question (str): Question (rich markup allowed).
        assume_yes (bool): Answer yes without asking.
        default (bool): Answer used when not interactive.
    Returns:
        bool: The answer.
    """
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return default
    return Confirm.ask(f"  [bold #9b5cff]?[/] {question}", console=console, default=default)


async def run_setup(console: Console, assume_yes: bool) -> int:
    """
    Pre-download external resources, asking before each heavy step.

    Args:
        console (Console): Rich console.
        assume_yes (bool): Do not ask (--yes).
    Returns:
        int: Process exit code.
    """
    from .net import HttpClient
    from .nlp import EmbeddingModel
    from .resources import ResourceManager

    s = Settings()
    s.build_rate_rules()
    cache = Cache(CACHE_DIR / "cache.db")
    http = HttpClient(s, cache)
    res = ResourceManager(http, DATA_DIR)
    console.print("[bold #00e5ff]› datasets[/] [grey58](IANA, PSL, Unicode, phishing feeds ~15 MB)[/]")
    if ask(console, "Download / refresh the datasets now?", assume_yes):
        for name, state in (await res.ensure_all(force=True)).items():
            colour = "#2ec4b6" if state in ("downloaded", "fresh") else "#ff2e63"
            console.print(f"   [{colour}]●[/] {name:<14} {state}")
    await http.close()
    cache.close()

    console.print("[bold #00e5ff]› headless Chromium[/] [grey58](deep-mode screenshots, ~150 MB)[/]")
    try:
        import playwright  # noqa: F401
    except ImportError:
        console.print("   [grey58]● skipped: playwright not installed (optional, deep mode)[/]")
    else:
        if ask(console, "Download Chromium for Playwright?", assume_yes):
            rc = subprocess.call([sys.executable, "-m", "playwright", "install", "chromium"])
            console.print("   [#2ec4b6]●[/] installed" if rc == 0 else f"   [#ff2e63]●[/] failed (exit {rc})")

    console.print("[bold #00e5ff]› multilingual embedding model[/] [grey58](deep-mode NLP, ~470 MB)[/]")
    try:
        import sentence_transformers  # noqa: F401
    except ImportError:
        console.print("   [grey58]● skipped: sentence-transformers not installed (optional, deep mode)[/]")
    else:
        if ask(console, "Download the NLP model?", assume_yes):
            model = EmbeddingModel()
            ok = await model.load()
            console.print("   [#2ec4b6]●[/] ready" if ok else f"   [#ff2e63]●[/] {model.error}")
    console.print(f"\n[grey58]data dir:[/] {DATA_DIR}\n[grey58]cache dir:[/] {CACHE_DIR}")
    return 0


def collect_targets(args: argparse.Namespace) -> list[str]:
    """
    Gather the domains to scan from the command line and from --file.

    Args:
        args (argparse.Namespace): Parsed arguments (targets already validated).
    Returns:
        list[str]: Validated domains, duplicates removed, order preserved.
    Raises:
        SystemExit: When the file cannot be read or contains invalid lines
            (every bad line is listed, nothing is scanned).
    """
    targets = list(args.target or [])
    if args.file:
        try:
            lines = Path(args.file).expanduser().read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise SystemExit(f"--file: cannot read {args.file}: {exc.strerror}") from exc
        errors: list[str] = []
        for number, line in enumerate(lines, 1):
            item = line.split("#", 1)[0].strip()
            if not item:
                continue
            try:
                targets.append(validate_domain(item))
            except InputError as exc:
                errors.append(f"  line {number}: {item!r}: {exc}")
        if errors:
            raise SystemExit(f"--file {args.file}: invalid entries, nothing was scanned\n" + "\n".join(errors))
    return list(dict.fromkeys(targets))


class ScanSession:
    """
    One run of the program: shared configuration and output for every target.

    Args (constructor):
        args (argparse.Namespace): Parsed arguments.
        console (Console): Rich console.
    """

    def __init__(self, args: argparse.Namespace, console: Console) -> None:
        """
        Build settings, renderer and progress display once for all targets.

        Args:
            args (argparse.Namespace): Parsed arguments.
            console (Console): Rich console.
        Returns:
            None
        """
        self.args, self.console = args, console
        self.settings = settings_from_args(args)
        self.headless = args.json or args.quiet
        self.renderer = ResultRenderer(console)
        self.live = LiveReporter(console, quiet=self.headless, show_activity=not args.no_activity)
        self.formats = {f.strip().lower() for f in args.format.split(",")} & {"json", "csv", "md"}

    async def scan(self, target: str) -> ScanResult | None:
        """
        Scan one domain, export the requested files and print its report.

        Args:
            target (str): Validated domain.
        Returns:
            ScanResult | None: Result, or None when the domain was rejected.
        """
        args = self.args
        reporter = SilentReporter() if self.headless else self.live
        work_dir = args.output or (CACHE_DIR / "screenshots-tmp")  # deep-mode screenshots only
        scanner = Scanner(self.settings, reporter, work_dir)
        try:
            if self.headless:
                result = await scanner.run(target)
            else:
                with self.live.live():
                    result = await scanner.run(target)
        except InputError as exc:
            self.console.print(f"[bold #ff2e63]✗[/] {target}: {exc}")
            return None
        outputs = export(result, args.output, self.formats) if args.output and self.formats else []
        if args.quiet:
            for path in outputs:
                self.console.print(path)
        if not self.headless:
            self.render(result, outputs)
        return result

    def render(self, result: ScanResult, outputs: list[str]) -> None:
        """
        Print the full terminal report of one scan.

        Args:
            result (ScanResult): Scan result.
            outputs (list[str]): Exported files.
        Returns:
            None
        """
        args, r = self.args, self.renderer
        r.target(result.target)
        r.services(result.services)
        r.summary(result)
        r.results(result, args.top, args.available, args.min_score, show_all=args.all)
        threats = [c for c in result.candidates if c.registered and c.category != "DEFENSIVE"]
        r.details(threats[: max(0, args.detail)])
        r.recommendations(result)
        r.footer(result, outputs)


async def run_scan(args: argparse.Namespace, console: Console) -> int:
    """
    Scan every requested domain, one after the other, and report.

    Targets run sequentially on purpose: in parallel they would multiply
    the request rate towards the shared services (RDAP, crt.sh, APIs).

    Args:
        args (argparse.Namespace): Parsed arguments.
        console (Console): Rich console.
    Returns:
        int: Process exit code (0 ok, 2 when no target could be scanned).
    """
    targets = collect_targets(args)
    session = ScanSession(args, console)
    if not session.headless:
        session.renderer.banner(session.settings)
    results: list[tuple[str, ScanResult | None]] = []
    for index, target in enumerate(targets, 1):
        if len(targets) > 1 and not session.headless:
            session.renderer.section(f"TARGET {index}/{len(targets)}  ·  {target}")
        results.append((target, await session.scan(target)))
    done = [r for _, r in results if r is not None]
    if args.json:
        payload = [to_jsonable(r) for r in done]
        data = payload[0] if len(targets) == 1 and payload else payload
        sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    elif len(targets) > 1 and not args.quiet:
        session.renderer.batch_summary(results)
    return 0 if done else 2


def main(argv: list[str] | None = None) -> int:
    """
    Program entry point.

    Args:
        argv (list[str] | None): Arguments (defaults to sys.argv[1:]).
    Returns:
        int: Process exit code.
    """
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "campaign":
        from .phishing.cli import run_campaign
        load_dotenv_files()  # pick up GOPHISH_URL / GOPHISH_API_KEY from a .env
        console = Console(highlight=False, no_color="--no-color" in raw, soft_wrap=False)
        try:
            return run_campaign(raw[1:], console)
        except KeyboardInterrupt:
            console.print("\n[bold #ffd000]▲[/] interrupted by user")
            return 130
    args = build_parser().parse_args(argv)
    console = Console(highlight=False, no_color=args.no_color, stderr=args.json, soft_wrap=False)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.ERROR, format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False, markup=False)],
    )
    for noisy in ("httpx", "httpcore", "hpack", "asyncio", "PIL"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    load_dotenv_files()

    if args.clear_cache:
        Cache(CACHE_DIR / "cache.db").clear()
        console.print("[#2ec4b6]●[/] cache cleared")
        return 0
    if args.setup:
        return asyncio.run(run_setup(console, args.yes))
    if not args.target and not args.file:
        build_parser().print_help()
        return 1
    try:
        return asyncio.run(run_scan(args, console))
    except KeyboardInterrupt:
        console.print("\n[bold #ffd000]▲[/] interrupted by user")
        return 130
