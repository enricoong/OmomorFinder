"""
Landing-page generation for the simulation.

The default landing page is an **awareness page**: the page a trainee reaches
after clicking the simulated link. It reveals that the message was a training
test and explains the red flags they should have noticed. It deliberately does
not imitate a real login and never asks for or stores a password - that keeps
the exercise safe and turns the click into a teachable moment.

A custom landing page can be supplied instead (see `campaign.build_campaign`),
in which case these builders are not used.
"""

from __future__ import annotations

from html import escape


def _flag_items(flags: list[str]) -> str:
    """
    Render the red-flag bullet list.

    Args:
        flags (list[str]): Already-filled red-flag sentences.
    Returns:
        str: HTML <li> items (escaped), or a single generic item if empty.
    """
    items = flags or ["Mittente, dominio e urgenza del messaggio non tornavano."]
    return "\n".join(f"      <li>{escape(flag)}</li>" for flag in items)


def build_awareness_landing(brand: str, brand_domain: str, flags: list[str],
                            teachings: list[str]) -> str:
    """
    Build the educational awareness landing page (safe default).

    Args:
        brand (str): Impersonated brand / company name.
        brand_domain (str): The legitimate company domain.
        flags (list[str]): Red flags to list (filled, de-duplicated).
        teachings (list[str]): One-line lessons from the scenarios used.
    Returns:
        str: A complete, self-contained HTML page (inline CSS, no scripts).
    """
    brand_e = escape(brand)
    lessons = "\n".join(f"      <li>{escape(t)}</li>" for t in teachings if t) or \
        "      <li>Verifica sempre mittente e dominio prima di cliccare.</li>"
    return f"""<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test di sicurezza - {brand_e}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
          margin: 0; background: #0f1115; color: #e6e8ee; }}
  .wrap {{ max-width: 680px; margin: 0 auto; padding: 48px 24px; }}
  .card {{ background: #171a21; border: 1px solid #262b36; border-radius: 14px; padding: 32px; }}
  .badge {{ display: inline-block; background: #ffcf33; color: #1a1a1a; font-weight: 700;
            padding: 6px 14px; border-radius: 999px; font-size: 14px; letter-spacing: .3px; }}
  h1 {{ font-size: 26px; margin: 18px 0 8px; }}
  p {{ line-height: 1.6; color: #c6cad4; }}
  h2 {{ font-size: 17px; margin-top: 28px; color: #9fd3ff; }}
  ul {{ line-height: 1.7; color: #d6d9e1; }}
  .foot {{ margin-top: 28px; font-size: 13px; color: #7b8190; border-top: 1px solid #262b36; padding-top: 16px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <span class="badge">⚠ Simulazione di phishing</span>
      <h1>Questo era un test di sicurezza</h1>
      <p>Il messaggio che hai appena aperto faceva parte di una <strong>simulazione
         di phishing</strong> organizzata a scopo di formazione interna per
         {brand_e}. Nessun dato e' stato raccolto e nessun sistema e' stato
         compromesso.</p>
      <p>In una situazione reale, a questo punto un attaccante avrebbe potuto
         rubare le tue credenziali. Ecco i segnali che avrebbero dovuto farti
         insospettire:</p>
      <h2>Segnali da riconoscere</h2>
      <ul>
{_flag_items(flags)}
      </ul>
      <h2>Cosa fare la prossima volta</h2>
      <ul>
{lessons}
      </ul>
      <p>Nel dubbio, non cliccare: raggiungi i portali aziendali dai preferiti o
         dall'intranet e segnala l'e-mail al reparto IT.</p>
      <div class="foot">
        Dominio legittimo dell'azienda: <strong>{escape(brand_domain)}</strong><br>
        Esercitazione didattica - OmomorFinder. Nessuna e-mail reale e' stata inviata da questo strumento.
      </div>
    </div>
  </div>
</body>
</html>
"""
