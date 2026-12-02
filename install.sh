#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# OmomorFinder installer for Linux: Debian-based (Kali, Ubuntu, Mint, Parrot),
# Fedora/RHEL-based, Arch-based, openSUSE and Alpine (the package manager is
# detected automatically).
#
# Most distros mark the system Python as "externally managed" (PEP 668), so the
# tool lives in a private virtual environment (.venv) next to this script and a
# small launcher is created in ~/.local/bin/omomorfinder.
#
# Without options a menu offers: automatic, automatic + deep mode, manual.
# Long operations show a spinner; their commands and output go to a log file
# (shown live with -v).
#
# Usage:
#   bash install.sh                  menu
#   bash install.sh --auto           automatic install (also -y / --yes)
#   bash install.sh --deep           automatic install including deep mode
#   bash install.sh --manual         confirm every step (add --deep / --no-deep)
#   bash install.sh -v ...           show every command and its output
#   bash install.sh --uninstall      remove launcher, .venv, cache and datasets
#   PYTHON=python3.12 bash install.sh   use a specific interpreter (default: python3)
# -----------------------------------------------------------------------------
set -Eeuo pipefail

# ---- presentation -------------------------------------------------------------
if [ -t 1 ]; then
  C1=$'\e[38;5;51m'; C2=$'\e[38;5;141m'; OK=$'\e[38;5;43m'; WARN=$'\e[38;5;220m'
  ERR=$'\e[38;5;197m'; DIM=$'\e[38;5;245m'; B=$'\e[1m'; R=$'\e[0m'; CLR=$'\r\e[K'
else
  C1=""; C2=""; OK=""; WARN=""; ERR=""; DIM=""; B=""; R=""; CLR=""
fi
ok()   { printf '  %s●%s %s\n' "$OK" "$R" "$*"; }
info() { printf '  %s•%s %s\n' "$C1" "$R" "$*"; }
warn() { printf '  %s▲%s %s\n' "$WARN" "$R" "$*"; }
die()  { printf '%s  %s✗%s %s\n' "$CLR" "$ERR" "$R" "$*" >&2; exit 1; }
trap 'die "unexpected error at line $LINENO (command: $BASH_COMMAND)"' ERR

STEPS=7
BAR_WIDTH=28

# progress N "title": overall bar for step N of STEPS (N = STEPS+1 means done).
progress() {
  local n="$1" title="$2" pct filled full="" empty="" counter
  pct=$(( (n - 1) * 100 / STEPS ))
  filled=$(( pct * BAR_WIDTH / 100 ))
  for ((i = 0; i < BAR_WIDTH; i++)); do
    if [ "$i" -lt "$filled" ]; then full+="█"; else empty+="░"; fi
  done
  counter="$n/$STEPS"
  [ "$n" -gt "$STEPS" ] && counter="   "
  printf '\n  %s%s%s%s%s%s %s%3d%%%s  %s%s%s  %s%s%s\n' "$C1" "$full" "$R" "$DIM" "$empty" "$R" \
    "$B" "$pct" "$R" "$DIM" "$counter" "$R" "$B" "$title" "$R"
}

# True when a controlling terminal can be read (false in pipes, CI, cron...).
has_tty() { { : </dev/tty; } 2>/dev/null; }

# ask "question" Y|N -> 0 for yes. Only manual mode really asks: automatic
# mode (and runs without a terminal) take the default answer silently.
ask() {
  local question="$1" default="${2:-Y}" answer hint
  if [ "$MODE" != "manual" ] || ! has_tty; then
    [ "$default" = "Y" ]; return
  fi
  if [ "$default" = "Y" ]; then hint="[Y/n]"; else hint="[y/N]"; fi
  printf '  %s?%s %s %s%s%s ' "$C2" "$R" "$question" "$DIM" "$hint" "$R"
  read -r answer </dev/tty || answer=""
  answer="${answer:-$default}"
  case "$answer" in [yYsS]*) return 0 ;; *) return 1 ;; esac
}

# task [--soft] "label" command...
# Runs a command with a spinner and the elapsed time; its output goes to the
# log (or to the screen with -v). On failure the end of the log is shown,
# unless --soft (the caller handles the failure itself). Returns the exit code.
TASK_PID=""
task() {
  local soft=0
  if [ "$1" = "--soft" ]; then soft=1; shift; fi
  local label="$1"; shift
  local start=$SECONDS rc=0 from
  printf '\n$ %s\n' "$*" >>"$LOG"
  from=$(wc -l <"$LOG")
  if [ "$VERBOSE" -eq 1 ]; then
    printf '    %s$ %s%s\n' "$DIM" "$*" "$R"
    "$@" 2>&1 | tee -a "$LOG" || rc=$?
  else
    "$@" >>"$LOG" 2>&1 </dev/null &
    TASK_PID=$!
    if [ -t 1 ]; then
      local frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏) i=0
      while kill -0 "$TASK_PID" 2>/dev/null; do
        printf '%s  %s%s%s %s %s%ds%s' "$CLR" "$C1" "${frames[i % 10]}" "$R" "$label" "$DIM" $((SECONDS - start)) "$R"
        i=$((i + 1))
        sleep 0.1
      done
    fi
    if wait "$TASK_PID"; then rc=0; else rc=$?; fi
    TASK_PID=""
  fi
  if [ "$rc" -eq 0 ]; then
    printf '%s' "$CLR"; ok "$label  ${DIM}$((SECONDS - start))s${R}"
  elif [ "$soft" -eq 0 ]; then
    printf '%s  %s✗%s %s failed (exit %d)\n' "$CLR" "$ERR" "$R" "$label" "$rc"
    if [ "$VERBOSE" -eq 0 ]; then
      printf '    %slast output (full log: %s):%s\n' "$DIM" "$LOG" "$R"
      tail -n +"$((from + 1))" "$LOG" | tail -n 12 | sed 's/^/    │ /'
    fi
  else
    printf '%s' "$CLR"
  fi
  return "$rc"
}
# Ctrl+C: background jobs ignore SIGINT in scripts, so stop the task explicitly.
trap 'printf "%s\n" "$CLR"; [ -n "$TASK_PID" ] && kill "$TASK_PID" 2>/dev/null; die "interrupted"' INT TERM

# Ask for the sudo password once, in the foreground, before a task that needs
# it (a task's output is hidden, so sudo could not prompt from there).
need_sudo() {
  if [ -n "$SUDO" ]; then
    info "administrator rights needed: $*"
    $SUDO -v || die "sudo authentication failed"
  fi
}

# ---- options ---------------------------------------------------------------------
MODE=""         # "", "auto" or "manual"
DEEP=""         # "", "yes" or "no"
VERBOSE=0
UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --auto|-y|--yes) MODE="auto" ;;
    --manual) MODE="manual" ;;
    --deep) DEEP="yes" ;;
    --no-deep) DEEP="no" ;;
    -v|--verbose) VERBOSE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $arg (see --help)" ;;
  esac
done
# "--deep" or "--no-deep" alone means "automatic", with or without deep mode
if [ -z "$MODE" ] && [ -n "$DEEP" ]; then MODE="auto"; fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"
VENV="$DIR/.venv"
VPY="$VENV/bin/python"
LAUNCHER="$HOME/.local/bin/omomorfinder"
PY="${PYTHON:-python3}"   # interpreter used to build .venv (override with PYTHON=...)
LOG="${XDG_CACHE_HOME:-$HOME/.cache}/omomorfinder/install.log"
mkdir -p "$(dirname "$LOG")"
printf '# OmomorFinder install log - %s\n' "$(date)" >"$LOG"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi
fi

# ---- distro family -----------------------------------------------------------------
# The package manager decides the family and the package names. It is used only
# for system packages (venv support, Chromium libraries), never for Python
# libraries, which always go into .venv.
PKG=""
for pm in apt-get dnf pacman zypper apk; do
  if command -v "$pm" >/dev/null 2>&1; then PKG="$pm"; break; fi
done
case "$PKG" in
  apt-get) FAMILY="Debian-based (apt)" ;;
  dnf)     FAMILY="Fedora/RHEL-based (dnf)" ;;
  pacman)  FAMILY="Arch-based (pacman)" ;;
  zypper)  FAMILY="openSUSE (zypper)" ;;
  apk)     FAMILY="Alpine (apk)" ;;
  *)       FAMILY="unknown package manager" ;;
esac

# Install system packages with the detected package manager (non-interactive).
pkg_install() {
  case "$PKG" in
    apt-get) $SUDO apt-get update -qq && $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf)     $SUDO dnf install -y "$@" ;;
    pacman)  $SUDO pacman -S --needed --noconfirm "$@" ;;
    zypper)  $SUDO zypper --non-interactive install "$@" ;;
    apk)     $SUDO apk add "$@" ;;
    *)       return 1 ;;
  esac
}

# Package that provides "python -m venv" with pip, per family.
venv_package() {
  case "$PKG" in
    apt-get)    echo "python${PYVER}-venv" ;;
    dnf|zypper) echo "python3-pip" ;;
    pacman)     echo "python-pip" ;;
    apk)        echo "py3-pip" ;;
  esac
}

# Package that provides python3 itself, per family (for the error hint).
python_package() {
  case "$PKG" in pacman) echo "python" ;; *) echo "python3" ;; esac
}

# Human-readable install command for hints, e.g. "sudo dnf install X".
pkg_hint() {
  case "$PKG" in
    apt-get) echo "sudo apt install $*" ;;
    dnf)     echo "sudo dnf install $*" ;;
    pacman)  echo "sudo pacman -S $*" ;;
    zypper)  echo "sudo zypper install $*" ;;
    apk)     echo "sudo apk add $*" ;;
    *)       echo "install $* with your package manager" ;;
  esac
}

# pip inside .venv, quiet and without the version nag.
vpip() { "$VPY" -m pip install --disable-pip-version-check -q "$@"; }

printf '\n  %s%sOmomorFinder%s installer  %s%s%s\n' "$B" "$C1" "$R" "$DIM" "$DIR" "$R"

# ---- uninstall ---------------------------------------------------------------------
if [ "$UNINSTALL" -eq 1 ]; then
  [ -z "$MODE" ] && MODE="manual"
  printf '\n  %sUninstall%s\n' "$B" "$R"
  if [ -e "$LAUNCHER" ] && ask "Remove the launcher $LAUNCHER?" Y; then rm -f "$LAUNCHER"; ok "launcher removed"; fi
  if [ -d "$VENV" ] && ask "Remove the virtual environment $VENV?" Y; then rm -rf "$VENV"; ok ".venv removed"; fi
  if ask "Remove cache and datasets (~/.cache/omomorfinder, ~/.local/share/omomorfinder)?" Y; then
    rm -rf "$HOME/.cache/omomorfinder" "$HOME/.local/share/omomorfinder"
    ok "cache and datasets removed"
  fi
  info "API keys in ~/.config/omomorfinder/.env were kept (delete them manually if needed)"
  ok "uninstalled"
  exit 0
fi

# ---- mode menu ------------------------------------------------------------------------
if [ -z "$MODE" ]; then
  if ! has_tty; then
    MODE="auto"
    info "no terminal: automatic installation"
  else
    if [ -x "$VPY" ]; then venv_line="reuse the existing virtual environment (.venv), or rebuild it if broken"
    else venv_line="create a private virtual environment (.venv) in this folder"; fi
    printf '\n  %sAutomatic installation will:%s\n' "$B" "$R"
    printf '    %s•%s %s\n' "$C1" "$R" "check Python and repair venv support if missing (may ask the sudo password)"
    printf '    %s•%s %s\n' "$C1" "$R" "$venv_line"
    printf '    %s•%s %s\n' "$C1" "$R" "install the core Python packages (~60 MB)"
    printf '    %s•%s %s\n' "$C1" "$R" "create the 'omomorfinder' command and add ~/.local/bin to PATH"
    printf '    %s•%s %s\n' "$C1" "$R" "download / refresh the datasets and create the API key template"
    printf '\n    %s1%s  Automatic              %srecommended, about 1 minute%s\n' "$B" "$R" "$DIM" "$R"
    printf '    %s2%s  Automatic + deep mode  %salso screenshots, OpenCV, multilingual NLP (~1.5 GB, several minutes)%s\n' "$B" "$R" "$DIM" "$R"
    printf '    %s3%s  Manual                 %sconfirm every step yourself%s\n' "$B" "$R" "$DIM" "$R"
    printf '    %sq%s  Quit\n' "$B" "$R"
    while [ -z "$MODE" ]; do
      printf '\n  %s?%s Choice %s[1]%s ' "$C2" "$R" "$DIM" "$R"
      read -r choice </dev/tty || choice="q"
      case "${choice:-1}" in
        1) MODE="auto"; DEEP="no" ;;
        2) MODE="auto"; DEEP="yes" ;;
        3) MODE="manual" ;;
        q|Q) printf '\n'; exit 0 ;;
        *) warn "type 1, 2, 3 or q" ;;
      esac
    done
  fi
fi
[ "$MODE" = "auto" ] && DEEP="${DEEP:-no}"
SUMMARY="mode: $MODE"
[ "$DEEP" = "yes" ] && SUMMARY+=" + deep"
[ "$VERBOSE" -eq 1 ] && SUMMARY+=", verbose"
info "$SUMMARY   ${DIM}log: $LOG${R}"

# ---- 1. system checks ------------------------------------------------------------------
progress 1 "System checks"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  ok "${PRETTY_NAME:-unknown OS}"
fi
if [ -n "$PKG" ]; then ok "$FAMILY"; else warn "$FAMILY: system packages must be installed by hand"; fi
command -v "$PY" >/dev/null 2>&1 || die "$PY not found: $(pkg_hint "$(python_package)")"
PYVER="$("$PY" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python $PYVER found, 3.11 or newer is required: install a newer one and rerun with PYTHON=python3.12 bash install.sh"
ok "Python $PYVER ($(command -v "$PY"))"

# ---- 2. venv capability --------------------------------------------------------------
progress 2 "Virtual environment support"
# Debian/Kali ship python3 without ensurepip: "python3 -m venv" then creates a
# broken environment without pip (other families usually work out of the box).
# Test it for real in a throw-away directory.
venv_works() {
  local tmp rc
  tmp="$(mktemp -d)"
  if "$PY" -m venv "$tmp/probe" && "$tmp/probe/bin/python" -m pip --version; then rc=0; else rc=1; fi
  rm -rf "$tmp"
  return "$rc"
}
if ! task --soft "$PY can create virtual environments with pip" venv_works; then
  VPKG="$(venv_package)"
  warn "$PY cannot create a working virtual environment (venv/pip support missing)"
  [ -n "$PKG" ] || die "install venv + pip support for Python $PYVER with your package manager, then rerun"
  if [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then die "install it as root: $(pkg_hint "$VPKG")"; fi
  ask "Install $VPKG with ${PKG%-get} now? (uses sudo)" Y || die "cannot continue without virtual environment support"
  need_sudo "installing $VPKG"
  if ! task "Installing $VPKG" pkg_install "$VPKG"; then
    [ "$PKG" = "apt-get" ] || die "package installation failed: $(pkg_hint "$VPKG")"
    task "Installing python3-venv" pkg_install python3-venv || die "package installation failed: $(pkg_hint python3-venv)"
  fi
  task "Virtual environments work now" venv_works || die "virtual environments still do not work after installing the package"
fi

# ---- 3. create / reuse .venv -------------------------------------------------------------
progress 3 "Project virtual environment (.venv)"
venv_healthy() { [ -x "$VPY" ] && "$VPY" -m pip --version >/dev/null 2>&1; }
if [ -d "$VENV" ] && venv_healthy; then
  if ask "A working .venv already exists. Reuse it?" Y; then
    ok "reusing $VENV"
  else
    rm -rf "$VENV"
  fi
elif [ -d "$VENV" ]; then
  warn ".venv exists but is broken (no python/pip inside, or built for an older Python)"
  ask "Delete and recreate it?" Y || die "cannot continue with a broken .venv"
  rm -rf "$VENV"
fi
if [ ! -d "$VENV" ]; then
  ask "Create the virtual environment in $VENV?" Y || die "installation cancelled"
  task "Creating .venv" "$PY" -m venv "$VENV" || die "could not create $VENV"
fi
"$VPY" -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)' || die ".venv is not an isolated environment"
venv_healthy || die "pip is not available inside .venv"
ok "$("$VPY" --version), $("$VPY" -m pip --version | cut -d' ' -f1-2), isolated from the system Python"

# ---- 4. core dependencies ------------------------------------------------------------------
progress 4 "Core Python packages (~60 MB)"
if ask "Install/update the core Python packages into .venv?" Y; then
  task "Updating pip, wheel, setuptools" vpip --upgrade pip wheel setuptools || die "pip update failed"
  task "Installing OmomorFinder and its dependencies" vpip -e . || die "dependency installation failed"
fi
"$VPY" -c 'import omomorfinder, httpx, dns, rich, bs4, lxml, PIL, numpy, mmh3, idna' 2>>"$LOG" \
  || die "core packages missing: rerun the installer and accept step 4"
ok "omomorfinder $("$VPY" -c 'import omomorfinder; print(omomorfinder.__version__)') and its dependencies import correctly"

# ---- 5. deep mode (optional) ----------------------------------------------------------------
progress 5 "Deep mode (optional): screenshots, OpenCV, multilingual NLP"
if [ -z "$DEEP" ]; then
  info "adds OpenCV, Playwright and PyTorch CPU + sentence-transformers (~1.5 GB on disk)"
  if ask "Install the deep-mode components?" N; then DEEP="yes"; else DEEP="no"; fi
fi
if [ "$DEEP" = "yes" ]; then
  task --soft "PyTorch CPU (largest download, be patient)" \
      vpip torch --index-url https://download.pytorch.org/whl/cpu \
    || warn "CPU-only torch wheel failed: sentence-transformers will pull the default build"
  task "OpenCV, Playwright, sentence-transformers" vpip -e ".[deep]" || die "deep-mode installation failed"
  info "headless Chromium (~150 MB) only screenshots suspicious pages; no window is opened"
  if [ "$PKG" = "apt-get" ]; then
    # Playwright installs Chromium's system libraries by itself only through apt.
    if ask "Download headless Chromium now, with its system libraries? (apt, uses sudo)" Y; then
      need_sudo "Chromium system libraries"
      if ! task --soft "Headless Chromium + system libraries" "$VPY" -m playwright install --with-deps chromium; then
        warn "system libraries could not be installed, downloading the browser only"
        task --soft "Headless Chromium" "$VPY" -m playwright install chromium \
          || warn "Chromium not installed: deep mode will skip screenshots"
      fi
    else
      info "skipped: it will be downloaded on the first --deep scan"
    fi
  elif ask "Download headless Chromium now?" Y; then
    task --soft "Headless Chromium" "$VPY" -m playwright install chromium \
      || warn "Chromium not installed: deep mode will skip screenshots"
    info "on $FAMILY its system libraries are not installed automatically: see README, 'Installazione'"
  else
    info "skipped: it will be downloaded on the first --deep scan"
  fi
else
  info "skipped (fast and standard profiles work without it; add it later with: bash install.sh --deep)"
fi

# ---- 6. launcher and PATH -------------------------------------------------------------------
# The launcher runs the tool with the .venv interpreter (no activation needed).
# Before starting it checks that .venv still works and, if not, explains why
# in plain words (venv deleted, folder moved, Python upgraded) and how to fix it.
write_launcher() {
  mkdir -p "$(dirname "$LAUNCHER")"
  {
    printf '#!/usr/bin/env bash\n'
    printf '# OmomorFinder launcher, generated by install.sh: runs the tool with the\n'
    printf "# project's private virtual environment (no need to activate it).\n"
    printf 'VPY=%q\nDIR=%q\n' "$VPY" "$DIR"
    cat <<'EOF'
if [ -t 2 ]; then Y=$'\e[38;5;220m'; C=$'\e[38;5;51m'; R=$'\e[0m'; else Y=""; C=""; R=""; fi
if [ ! -x "$VPY" ]; then
  printf '%s: %s: No such file or directory\n' "$0" "$VPY" >&2
  if [ -d "$DIR" ]; then
    printf '  %s▲%s The virtual environment (.venv) is missing: are you sure it was created?\n' "$Y" "$R" >&2
    printf '    Create it with:  %scd %q && bash install.sh%s\n' "$C" "$DIR" "$R" >&2
  else
    printf '  %s▲%s The project folder %s was moved or deleted.\n' "$Y" "$R" "$DIR" >&2
    printf '    Run %sbash install.sh%s from its new location to update this command.\n' "$C" "$R" >&2
  fi
  exit 127
fi
if ! "$VPY" -P -c 'import omomorfinder' 2>/dev/null; then
  printf '%s: the virtual environment %s cannot load OmomorFinder\n' "$0" "${VPY%/bin/python}" >&2
  printf '  %s▲%s It is incomplete or was built for an older Python (system upgrade?).\n' "$Y" "$R" >&2
  printf '    Rebuild it with:  %scd %q && bash install.sh%s\n' "$C" "$DIR" "$R" >&2
  exit 1
fi
exec "$VPY" -P -m omomorfinder "$@"  # -P: never import from the current folder
EOF
  } > "$LAUNCHER"
  chmod +x "$LAUNCHER"
}

progress 6 "Command 'omomorfinder'"
if ask "Create the launcher $LAUNCHER?" Y; then
  write_launcher
  ok "command created: $LAUNCHER"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ok "~/.local/bin is already in PATH" ;;
    *)
      RC="$HOME/.bashrc"
      case "${SHELL:-}" in *zsh) RC="$HOME/.zshrc" ;; esac
      if ask "Add ~/.local/bin to PATH in $RC?" Y; then
        # shellcheck disable=SC2016
        grep -qs 'HOME/.local/bin' "$RC" || printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$RC"
        ok "PATH updated in $RC (open a new terminal or run: source $RC)"
      else
        info "run it as $LAUNCHER, or add ~/.local/bin to PATH yourself"
      fi
      ;;
  esac
else
  info "skipped: run it as $VPY -m omomorfinder"
fi

# ---- 7. datasets, API keys, self-test -------------------------------------------------------
progress 7 "Datasets, API keys and self-test"
if [ "$MODE" = "manual" ] && has_tty && [ "$VERBOSE" -eq 0 ]; then
  # manual: --setup asks its own questions, so it runs in the foreground
  "$VPY" -m omomorfinder --setup || warn "setup incomplete: datasets will be fetched on the first scan"
else
  task --soft "Downloading / refreshing datasets (IANA, PSL, Unicode, phishing feeds)" \
      "$VPY" -m omomorfinder --setup --yes \
    || warn "setup incomplete: datasets will be fetched on the first scan (details in $LOG)"
fi
CFG="$HOME/.config/omomorfinder"
if [ ! -f "$CFG/.env" ]; then
  if ask "Create the API key template $CFG/.env (VirusTotal, AbuseIPDB, urlscan)?" Y; then
    mkdir -p "$CFG"
    cp .env.example "$CFG/.env"
    chmod 600 "$CFG/.env"
    ok "API key template created: $CFG/.env"
    info "add your keys to enable the optional services: nano $CFG/.env"
  fi
else
  ok "API key file already present: $CFG/.env"
fi
"$VPY" -m omomorfinder --version >/dev/null 2>>"$LOG" || die "self-test failed: omomorfinder does not start"
ok "self-test passed: $("$VPY" -m omomorfinder --version)"

progress $((STEPS + 1)) "Installation complete"
printf '\n  %stry:%s  %somomorfinder example.com%s   %s(help: omomorfinder --help)%s\n\n' \
  "$B" "$R" "$C1" "$R" "$DIM" "$R"
