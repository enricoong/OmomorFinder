"""
Terminal user interface (rich), split by responsibility:

    theme.py     palette, semantic styles, banner art, gradients
    widgets.py   badges, danger bars, "why" text, tags
    live.py      live progress + "live commands" panel (Reporter protocol)
    render.py    final report: target, summary, tables, details, advice

`LiveReporter`, `SilentReporter` and `ResultRenderer` are exposed lazily (PEP
562): importing a light submodule such as `omomorfinder.ui.theme` must not drag
in `render` and the whole analysis pipeline behind it. This keeps the phishing
sub-command, which only needs the palette, free of the scanner's heavy imports.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

__all__ = ["LiveReporter", "ResultRenderer", "SilentReporter"]

if TYPE_CHECKING:
    from .live import LiveReporter, SilentReporter
    from .render import ResultRenderer


def __getattr__(name: str) -> Any:
    """
    Import the heavy UI classes on first access (PEP 562).

    Args:
        name (str): Attribute requested from the package.
    Returns:
        Any: The requested class.
    Raises:
        AttributeError: For any other attribute name.
    """
    if name in ("LiveReporter", "SilentReporter"):
        from . import live
        return getattr(live, name)
    if name == "ResultRenderer":
        from .render import ResultRenderer
        return ResultRenderer
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
