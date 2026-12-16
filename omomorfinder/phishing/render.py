"""
Terminal rendering of a simulated campaign.

Prints a prominent simulation-only banner, a summary, one card per audience
segment (scenario, recipients, sender, subject, body preview, red flags and
the awareness lesson) and the list of exported files. The look reuses the
scanner's palette so the two sub-commands feel like one tool.
"""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ..ui.theme import ACCENT, DIM, MUTED, PALETTE, gradient
from .models import Campaign

_DIFFICULTY = {"easy": "#2ec4b6", "medium": "#ffd000", "hard": "#ff2e63"}

_LANDING_LABEL = {
    "login": "pagina di login (realistica, capture OFF)",
    "awareness": "pagina di awareness (built-in)",
}


class CampaignRenderer:
    """
    Prints a `Campaign` to the terminal.

    Args (constructor):
        console (Console): Rich console.
    """

    def __init__(self, console: Console) -> None:
        """
        Store the console.

        Args:
            console (Console): Rich console.
        Returns:
            None
        """
        self.console = console

    def _section(self, title: str) -> None:
        """
        Print a gradient section rule.

        Args:
            title (str): Section title.
        Returns:
            None
        """
        self.console.print()
        self.console.print(Rule(gradient(f" {title} ", bold=True), style="grey27", characters="─"))

    def disclaimer(self) -> None:
        """
        Print the simulation-only notice. Always shown, first.

        Returns:
            None
        """
        text = Text.assemble(
            ("  ⚠  SIMULAZIONE DIDATTICA  ", "bold black on #ffd000"),
            ("  Nessuna e-mail inviata, nessuna campagna lanciata, nessun dato raccolto. ", "bold #ffd000"),
            ("Solo contenuti per un test di awareness autorizzato.", MUTED),
        )
        self.console.print(Padding(text, (1, 0, 0, 0)))

    def summary(self, campaign: Campaign) -> None:
        """
        Print the campaign header and key numbers.

        Args:
            campaign (Campaign): The campaign.
        Returns:
            None
        """
        self._section("CAMPAIGN")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style=f"bold {PALETTE[1]}", justify="right")
        grid.add_column()
        grid.add_row("name", Text(campaign.name, style="bold white"))
        grid.add_row("brand", f"{campaign.brand}  [{MUTED}]({campaign.brand_domain})[/]")
        grid.add_row("lookalike domains", ", ".join(campaign.spoof_domains) or "-")
        grid.add_row("recipients", f"{campaign.recipients_total}")
        grid.add_row("segments", f"{len(campaign.emails)}")
        grid.add_row("landing", _LANDING_LABEL.get(campaign.landing_source, campaign.landing_source))
        self.console.print(Padding(grid, (1, 2, 0, 2)))

    def emails(self, campaign: Campaign) -> None:
        """
        Print one detailed card per generated e-mail (segment).

        Args:
            campaign (Campaign): The campaign.
        Returns:
            None
        """
        self._section("GENERATED E-MAILS")
        for email in campaign.emails:
            diff_color = _DIFFICULTY.get(email.difficulty, MUTED)
            title = Text.assemble(
                (f" segmento: {email.segment} ", "bold white"), " ",
                (f" {email.difficulty.upper()} ", f"bold black on {diff_color}"), " ",
                (email.scenario_name, f"bold {PALETTE[0]}"),
            )
            body = Table.grid(padding=(0, 1), expand=True)
            body.add_column(style=f"bold {PALETTE[1]}", justify="right", no_wrap=True, width=12)
            body.add_column(overflow="fold")
            body.add_row("pretesto", Text(email.pretext, style=MUTED))
            shown = ", ".join(email.recipients[:5]) + (f"  … (+{len(email.recipients) - 5})"
                                                        if len(email.recipients) > 5 else "")
            body.add_row("destinatari", f"{len(email.recipients)}  [{DIM}]{shown}[/]")
            body.add_row("mittente", Text(email.sender, style="#ff7b00"))
            body.add_row("link", Text(email.landing_url, style="#ff2e63 underline"))
            body.add_row("oggetto", Text(email.subject, style="bold white"))
            body.add_row("", "")
            body.add_row("corpo", Text(email.body_text, style="grey82"))
            if email.red_flags:
                body.add_row("", "")
                flags = Text()
                for flag in email.red_flags:
                    if flags.plain:
                        flags.append("\n")
                    flags.append("● ", style="#ff2e63")
                    flags.append(flag, style="grey82")
                body.add_row("segnali", flags)
            if email.teaching:
                body.add_row("lezione", Text(email.teaching, style="#4cc9f0"))
            self.console.print(Padding(Panel(
                body, title=title, title_align="left", border_style="grey30",
                box=box.ROUNDED, padding=(1, 2)), (1, 1, 0, 1)))

    def footer(self, outputs: list[str]) -> None:
        """
        Print the exported files (if any) and a closing reminder.

        Args:
            outputs (list[str]): Paths written by the exporter.
        Returns:
            None
        """
        self.console.print()
        self.console.print(Rule(style="grey27"))
        if outputs:
            self.console.print(Text.assemble(("  ↳ ", PALETTE[2]), ("exported ", MUTED),
                                             (f"{len(outputs)} files for Gophish", f"bold {PALETTE[0]}")))
            for path in outputs:
                self.console.print(Text.assemble(("     ", ""), (path, f"{ACCENT}")))
        self.console.print(Padding(Text(
            "Ricorda: nessuna e-mail inviata e nessuna campagna creata. Carica i contenuti nel tuo "
            "Gophish autorizzato con --push, poi raccogli gli screenshot per l'ente.", style=MUTED),
            (1, 2, 1, 2)))

    def render(self, campaign: Campaign, outputs: list[str]) -> None:
        """
        Print the whole campaign report.

        Args:
            campaign (Campaign): The campaign.
            outputs (list[str]): Exported file paths (may be empty).
        Returns:
            None
        """
        self.disclaimer()
        self.summary(campaign)
        self.emails(campaign)
        self.footer(outputs)
