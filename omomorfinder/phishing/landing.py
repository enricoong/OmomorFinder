"""
Landing-page generation for the simulation.

Two built-in pages are available:

* `build_login_landing` (default) - a realistic, brand-styled **login page**.
  It is what an attacker's credential-harvest page would look like, so the
  deliverable screenshots show a convincing lure. It is **never launched** and
  the Gophish page object is always created with credential/password capture
  **off** (see `gophish.page_payload`), so even if it were served it would
  store nothing.
* `build_awareness_landing` - the educational page a trainee would reach in a
  real exercise: it reveals the test and lists the red flags. Selected with
  ``--landing-style awareness``.

A custom landing page can be supplied instead (see `campaign.build_campaign`),
in which case these builders are not used.
"""

from __future__ import annotations

from html import escape

# Not shown on screen; marks the HTML as a simulation artefact for anyone who
# inspects the page source.
_SIM_MARKER = ("<!-- OmomorFinder simulation artefact: authorised security-awareness "
               "test. Not launched, no data captured. -->")


def build_login_landing(brand: str, brand_domain: str) -> str:
    """
    Build a realistic, brand-styled login page (capture stays off in Gophish).

    Args:
        brand (str): Impersonated brand / company name.
        brand_domain (str): The legitimate company domain (shown in the footer).
    Returns:
        str: A complete, self-contained HTML page (inline CSS, no scripts).
    """
    brand_e = escape(brand)
    domain_e = escape(brand_domain)
    initial = escape((brand.strip()[:1] or "A").upper())
    return f"""<!doctype html>
{_SIM_MARKER}
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Accedi - {brand_e}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
          margin: 0; min-height: 100vh; display: flex; align-items: center;
          justify-content: center; background: #f0f2f5; color: #1c1e21; }}
  .card {{ background: #fff; width: 100%; max-width: 380px; margin: 24px;
           border: 1px solid #dddfe2; border-radius: 12px; padding: 32px 28px;
           box-shadow: 0 2px 12px rgba(0,0,0,.08); }}
  .logo {{ width: 56px; height: 56px; margin: 0 auto 16px; border-radius: 12px;
           background: #0a66c2; color: #fff; font-size: 28px; font-weight: 700;
           display: flex; align-items: center; justify-content: center; }}
  h1 {{ font-size: 20px; text-align: center; margin: 0 0 4px; }}
  .sub {{ text-align: center; color: #606770; font-size: 14px; margin: 0 0 22px; }}
  label {{ display: block; font-size: 13px; font-weight: 600; margin: 14px 0 6px; }}
  input {{ width: 100%; padding: 12px 14px; font-size: 15px; border: 1px solid #ccd0d5;
           border-radius: 8px; }}
  input:focus {{ outline: none; border-color: #0a66c2; box-shadow: 0 0 0 2px #0a66c233; }}
  button {{ width: 100%; margin-top: 22px; padding: 12px; font-size: 16px; font-weight: 600;
            color: #fff; background: #0a66c2; border: 0; border-radius: 8px; cursor: pointer; }}
  button:hover {{ background: #084c92; }}
  .link {{ display: block; text-align: center; color: #0a66c2; font-size: 13px;
           margin-top: 16px; text-decoration: none; }}
  .foot {{ margin-top: 24px; padding-top: 16px; border-top: 1px solid #e4e6eb;
           text-align: center; color: #8a8d91; font-size: 12px; }}
</style>
</head>
<body>
  <form class="card" method="post" action="">
    <div class="logo">{initial}</div>
    <h1>Accedi al tuo account</h1>
    <p class="sub">Usa le credenziali aziendali {brand_e}</p>
    <label for="email">Indirizzo e-mail</label>
    <input id="email" type="email" name="email" autocomplete="username"
           placeholder="nome.cognome@{domain_e}" required>
    <label for="password">Password</label>
    <input id="password" type="password" name="password" autocomplete="current-password"
           placeholder="La tua password" required>
    <button type="submit">Accedi</button>
    <a class="link" href="#">Password dimenticata?</a>
    <div class="foot">&copy; {brand_e} &middot; {domain_e}</div>
  </form>
</body>
</html>
"""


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
    Build the educational awareness landing page.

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
{_SIM_MARKER}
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
