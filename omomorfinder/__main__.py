"""
Allow `python -m omomorfinder <target>`.
<<<<<<< HEAD

When a third-party dependency cannot be imported, the interpreter in use is
almost always the wrong one (system Python instead of the project's .venv):
a short, actionable hint replaces the raw traceback.
=======
>>>>>>> d111e93ed5b464089799d01c236063234abc4f90
"""

import sys

<<<<<<< HEAD
try:
    from .cli import main
except ModuleNotFoundError as exc:
    if (exc.name or "").split(".")[0] == "omomorfinder":
        raise  # a genuine bug inside the package: keep the traceback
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
=======
from .cli import main
>>>>>>> d111e93ed5b464089799d01c236063234abc4f90

if __name__ == "__main__":
    sys.exit(main())
