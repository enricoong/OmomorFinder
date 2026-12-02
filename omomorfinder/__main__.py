"""
Allow `python -m omomorfinder <target>` and `python -m omomorfinder campaign`.

When a third-party dependency cannot be imported, the interpreter in use is
almost always the wrong one (system Python instead of the project's .venv):
a short, actionable hint replaces the raw traceback.

The `campaign` sub-command (phishing simulation) is dispatched here *before*
the scanner is imported, so it runs with only its own light dependencies and
does not pull in the heavy analysis stack (httpx, lxml, numpy, …).
"""

import sys


def _fail_missing(exc: ModuleNotFoundError) -> None:
    """
    Print a friendly hint for a missing dependency and exit.

    Args:
        exc (ModuleNotFoundError): The import error that occurred.
    Returns:
        None
    Raises:
        SystemExit: Always (exit code 1).
    """
    if (exc.name or "").split(".")[0] == "omomorfinder":
        raise exc  # a genuine bug inside the package: keep the traceback
    mark = "\033[38;5;220m▲\033[0m" if sys.stderr.isatty() else "▲"
    head = f"omomorfinder: missing Python package '{exc.name}' (interpreter: {sys.executable})\n"
    if sys.prefix == sys.base_prefix:  # system Python, no virtual environment active
        hint = (f"  {mark} Are you sure you are in the project's virtual environment? Use the 'omomorfinder'\n"
                "    command, or activate it: source .venv/bin/activate  (not installed yet? bash install.sh)\n")
    else:  # inside a virtual environment that lacks the dependencies
        hint = (f"  {mark} The virtual environment {sys.prefix} is incomplete or was built for another Python.\n"
                "    Rebuild it from the project folder with: bash install.sh\n")
    sys.stderr.write(head + hint)
    sys.exit(1)


def _run_scan(argv: list[str]) -> int:
    """
    Run the scanner entry point (heavy dependencies loaded lazily).

    Args:
        argv (list[str]): Command-line arguments.
    Returns:
        int: Process exit code.
    """
    try:
        from .cli import main
    except ModuleNotFoundError as exc:
        _fail_missing(exc)
    return main(argv)


def _run_campaign(argv: list[str]) -> int:
    """
    Run the phishing-simulation sub-command (light dependencies only).

    Args:
        argv (list[str]): Arguments including the leading "campaign" word.
    Returns:
        int: Process exit code.
    """
    try:
        from rich.console import Console

        from .config import load_dotenv_files
        from .phishing.cli import run_campaign
    except ModuleNotFoundError as exc:
        _fail_missing(exc)
    console = Console(highlight=False, no_color="--no-color" in argv, soft_wrap=False)
    load_dotenv_files()
    try:
        return run_campaign(argv[1:], console)
    except KeyboardInterrupt:
        console.print("\n[bold #ffd000]▲[/] interrupted by user")
        return 130


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "campaign":
        sys.exit(_run_campaign(args))
    sys.exit(_run_scan(args))
