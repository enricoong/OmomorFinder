"""
Parse the recipient list for a simulated campaign.

Two input shapes are accepted in the same file:

* one e-mail address per line (``mario.rossi@example.com``), or
* a CSV row with optional columns. A header row is detected automatically;
  otherwise the positional order is
  ``email, first_name, last_name, department, seniority, position``.

Lines that are blank or start with ``#`` are ignored. The addresses are used
only to personalise and segment the content - they are never contacted.

When no recipient file is supplied, `sample_recipients()` returns a small,
clearly fake set so the staged Gophish campaign still has a complete target
group to screenshot. The sample addresses live on ``example.com`` (an IANA
reserved domain that cannot receive mail).
"""

from __future__ import annotations

import csv
import io
import re

from .models import Recipient

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Map common department spellings (IT and EN) onto the audience tags.
_DEPT_ALIASES: dict[str, str] = {
    "informatica": "it", "sistemi": "it", "ict": "it", "edp": "it", "it": "it",
    "sviluppo": "developer", "dev": "developer", "developer": "developer", "engineering": "developer",
    "amministrazione": "finance", "contabilita": "finance", "finance": "finance", "finanza": "finance",
    "risorse umane": "hr", "personale": "hr", "hr": "hr",
    "vendite": "sales", "commerciale": "sales", "sales": "sales",
    "supporto": "support", "assistenza": "support", "helpdesk": "support", "support": "support",
    "direzione": "exec", "cda": "exec", "management": "exec", "exec": "exec",
}

_SENIORITY_ALIASES: dict[str, str] = {
    "dipendente": "staff", "impiegato": "staff", "staff": "staff",
    "responsabile": "manager", "manager": "manager", "capo": "manager",
    "dirigente": "exec", "direttore": "exec", "ceo": "exec", "cfo": "exec", "exec": "exec",
}


class RecipientError(ValueError):
    """Raised when the recipient list cannot be parsed."""


def _name_from_email(email: str) -> tuple[str, str]:
    """
    Derive a plausible first/last name from an address local part.

    Args:
        email (str): Full e-mail address.
    Returns:
        tuple[str, str]: (first_name, last_name); last name may be empty.
    """
    local = email.split("@", 1)[0]
    parts = [p for p in re.split(r"[._\-+]", local) if p and not p.isdigit()]
    if not parts:
        return "", ""
    first = parts[0].capitalize()
    last = parts[1].capitalize() if len(parts) > 1 else ""
    return first, last


def _normalise_department(value: str) -> str:
    """
    Map a free-form department onto an audience tag when possible.

    Args:
        value (str): Raw department/role text.
    Returns:
        str: An audience tag (see AUDIENCES) or the lower-cased original.
    """
    key = value.strip().lower()
    return _DEPT_ALIASES.get(key, key)


def _make_recipient(email: str, first: str = "", last: str = "", dept: str = "",
                    seniority: str = "", position: str = "", locale: str = "") -> Recipient:
    """
    Build one `Recipient`, filling the name from the address when missing.

    Args:
        email (str): Validated e-mail address.
        first (str): First name (optional).
        last (str): Last name (optional).
        dept (str): Department / role (optional).
        seniority (str): Seniority word (optional).
        position (str): Job title (optional).
        locale (str): Language tag (optional).
    Returns:
        Recipient: The assembled recipient.
    """
    if not first and not last:
        first, last = _name_from_email(email)
    return Recipient(
        email=email,
        first_name=first.strip(),
        last_name=last.strip(),
        department=_normalise_department(dept),
        seniority=_SENIORITY_ALIASES.get(seniority.strip().lower(), "staff"),
        position=position.strip(),
        locale=locale.strip(),
    )


def _is_header(cells: list[str]) -> bool:
    """
    Decide whether a CSV row is a header (names) rather than data.

    Args:
        cells (list[str]): The row's cells.
    Returns:
        bool: True if the first cell is not an e-mail and mentions "email".
    """
    head = [c.strip().lower() for c in cells]
    return bool(head) and not _EMAIL_RE.match(head[0]) and any("mail" in c for c in head)


def _parse_csv_row(cells: list[str], columns: list[str] | None) -> Recipient | None:
    """
    Turn one CSV row into a `Recipient`.

    Args:
        cells (list[str]): Row cells.
        columns (list[str] | None): Header column names, if a header was seen.
    Returns:
        Recipient | None: The recipient, or None when no valid e-mail is found.
    """
    cells = [c.strip() for c in cells]
    if columns:
        row = {columns[i]: cells[i] for i in range(min(len(columns), len(cells)))}
        email = row.get("email", "")
        if not _EMAIL_RE.match(email):
            return None
        return _make_recipient(
            email,
            first=row.get("first_name", "") or row.get("first", "") or row.get("nome", ""),
            last=row.get("last_name", "") or row.get("last", "") or row.get("cognome", ""),
            dept=row.get("department", "") or row.get("dept", "") or row.get("reparto", ""),
            seniority=row.get("seniority", "") or row.get("ruolo", ""),
            position=row.get("position", "") or row.get("title", ""),
            locale=row.get("locale", "") or row.get("lang", ""),
        )
    # No header: positional email, first, last, department, seniority, position.
    if not cells or not _EMAIL_RE.match(cells[0]):
        return None
    padded = cells + [""] * (6 - len(cells))
    return _make_recipient(padded[0], padded[1], padded[2], padded[3], padded[4], padded[5])


def parse_recipients(text: str) -> list[Recipient]:
    """
    Parse the whole recipient file into unique `Recipient` objects.

    Args:
        text (str): File contents (plain e-mails and/or CSV rows).
    Returns:
        list[Recipient]: Recipients, de-duplicated by address, order preserved.
    Raises:
        RecipientError: When no valid e-mail address is found, or a non-comment
            line carries something that is clearly meant to be an address but
            is malformed.
    """
    recipients: list[Recipient] = []
    seen: set[str] = set()
    columns: list[str] | None = None
    errors: list[str] = []

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if raw.lstrip().startswith("#") else raw.strip()
        if not line:
            continue
        if "," in line or ";" in line or "\t" in line:
            dialect = csv.excel
            if ";" in line and "," not in line:
                dialect = csv.excel_tab if "\t" in line else _semicolon_dialect()
            cells = next(csv.reader(io.StringIO(line), dialect))
            if _is_header(cells):
                columns = [c.strip().lower().replace(" ", "_") for c in cells]
                continue
            recipient = _parse_csv_row(cells, columns)
        else:
            recipient = _make_recipient(line) if _EMAIL_RE.match(line) else None

        if recipient is None:
            errors.append(f"  line {number}: {line!r} is not a valid e-mail address")
            continue
        if recipient.email.lower() in seen:
            continue
        seen.add(recipient.email.lower())
        recipients.append(recipient)

    if not recipients:
        detail = ("\n" + "\n".join(errors)) if errors else ""
        raise RecipientError("no valid e-mail address found in the recipient list" + detail)
    return recipients


def sample_recipients() -> list[Recipient]:
    """
    A small, obviously fake target group for when no roster is supplied.

    Used so a staged Gophish campaign still has a complete group to screenshot.
    Every address is on ``example.com`` (reserved, cannot receive mail) and
    spans a few departments/seniorities so the per-segment targeting shows.

    Returns:
        list[Recipient]: Four sample recipients.
    """
    return [
        _make_recipient("mario.rossi@example.com", "Mario", "Rossi", "finance", "staff", "Contabile"),
        _make_recipient("laura.bianchi@example.com", "Laura", "Bianchi", "it", "manager", "IT Manager"),
        _make_recipient("giulia.verdi@example.com", "Giulia", "Verdi", "hr", "staff", "HR Specialist"),
        _make_recipient("paolo.neri@example.com", "Paolo", "Neri", "exec", "exec", "Direttore"),
    ]


def _semicolon_dialect() -> type[csv.Dialect]:
    """
    A CSV dialect using ';' as delimiter (common in Italian spreadsheets).

    Returns:
        type[csv.Dialect]: Dialect class with a semicolon delimiter.
    """
    class _Semicolon(csv.excel):
        delimiter = ";"

    return _Semicolon
