"""
The pretext library and the per-segment scenario picker.

Each `Scenario` is a reusable template tagged by the audience it fits. The
bodies are written in Italian (the typical target of an internal awareness
test) and deliberately contain realistic red flags - urgency, a lookalike
domain, a generic greeting - so the awareness landing page can point them out.

Adding a scenario is just appending a `Scenario` to `SCENARIOS`; nothing else
in the subsystem needs to change.
"""

from __future__ import annotations

from .models import Recipient, Scenario

# --------------------------------------------------------------------------
# Pretext library. Placeholders: {brand} {first_name} {sender_name}
# {spoof_domain} {link} {deadline}. The {link} always points at the lookalike
# domain so the trainee can learn to inspect it.
# --------------------------------------------------------------------------
SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        id="it-password",
        name="Scadenza password IT",
        pretext="Avviso del reparto IT: la password aziendale sta per scadere.",
        audiences={"generic", "it", "support"},
        difficulty="easy",
        sender_name="Supporto IT {brand}",
        sender_local="it-support",
        landing="login",
        subject="[Azione richiesta] La tua password {brand} scade tra 24 ore",
        body=(
            "Gentile utente,\n\n"
            "il nostro sistema ha rilevato che la password del tuo account {brand} "
            "scadra' entro il {deadline}. Per non perdere l'accesso a posta e "
            "applicazioni aziendali, conferma subito le tue credenziali:\n\n"
            "   {link}\n\n"
            "Se non aggiorni la password entro il termine, l'account verra' "
            "temporaneamente sospeso.\n\n"
            "Cordiali saluti,\n{sender_name}\nHelp Desk {brand}"
        ),
        red_flags=(
            "Saluto generico 'Gentile utente' invece del tuo nome",
            "Urgenza artificiale: scadenza entro 24 ore",
            "Il link punta a {spoof_domain}, non al dominio reale {brand}",
            "Minaccia di sospensione dell'account",
        ),
        teaching="Il reparto IT non chiede mai di confermare la password tramite un link via e-mail.",
    ),
    Scenario(
        id="it-mfa",
        name="Ri-registrazione MFA",
        pretext="Finta migrazione del sistema di autenticazione a piu' fattori.",
        audiences={"generic", "it", "developer"},
        difficulty="hard",
        sender_name="Sicurezza Informatica {brand}",
        sender_local="mfa-security",
        landing="login",
        subject="Migrazione MFA: ri-registra il tuo dispositivo entro il {deadline}",
        body=(
            "Ciao {first_name},\n\n"
            "stiamo aggiornando il sistema di autenticazione a piu' fattori (MFA). "
            "Tutti i dispositivi devono essere nuovamente registrati entro il "
            "{deadline}, altrimenti l'accesso VPN e webmail verra' bloccato.\n\n"
            "Avvia la ri-registrazione dal portale sicuro:\n   {link}\n\n"
            "Grazie per la collaborazione,\n{sender_name}"
        ),
        red_flags=(
            "Dominio del portale ({spoof_domain}) diverso da quello aziendale",
            "Pressione a 'ri-registrare' le credenziali MFA fuori dai canali ufficiali",
            "Richiesta plausibile ma non annunciata dai canali interni",
        ),
        teaching="Le migrazioni MFA vengono comunicate dai canali ufficiali; verifica sempre l'URL del portale.",
    ),
    Scenario(
        id="hr-payslip",
        name="Busta paga HR",
        pretext="Finta notifica delle risorse umane su busta paga / cedolino.",
        audiences={"generic", "hr", "finance"},
        difficulty="medium",
        sender_name="Risorse Umane {brand}",
        sender_local="hr-portal",
        landing="document",
        subject="Cedolino di questo mese disponibile - verifica i dati",
        body=(
            "Buongiorno {first_name},\n\n"
            "il cedolino di questo mese e' disponibile sul portale HR. Abbiamo "
            "rilevato un dato bancario mancante: ti chiediamo di verificarlo per "
            "non ritardare l'accredito dello stipendio.\n\n"
            "Accedi al portale:\n   {link}\n\n"
            "Ufficio del Personale\n{sender_name}"
        ),
        red_flags=(
            "Riferimento a dati bancari da 'verificare'",
            "Link verso {spoof_domain} invece del portale HR ufficiale",
            "Leva sull'accredito dello stipendio per spingere all'azione",
        ),
        teaching="I portali HR si raggiungono dai preferiti/intranet, non da link ricevuti via e-mail.",
    ),
    Scenario(
        id="hr-welfare",
        name="Welfare / benefit aziendali",
        pretext="Finta campagna di adesione ai benefit aziendali con scadenza.",
        audiences={"generic", "hr"},
        difficulty="easy",
        sender_name="Welfare {brand}",
        sender_local="welfare",
        landing="document",
        subject="Ultimi giorni per aderire al piano welfare {brand}",
        body=(
            "Gentile collega,\n\n"
            "le adesioni al nuovo piano welfare aziendale chiudono il {deadline}. "
            "Completa la registrazione per non perdere i buoni acquisto previsti "
            "per quest'anno:\n\n   {link}\n\n"
            "Team Welfare\n{sender_name}"
        ),
        red_flags=(
            "Saluto generico 'Gentile collega'",
            "Incentivo (buoni acquisto) + scadenza imminente",
            "Dominio {spoof_domain} non riconducibile all'azienda",
        ),
        teaching="Le iniziative welfare si verificano con HR prima di inserire dati personali.",
    ),
    Scenario(
        id="finance-invoice",
        name="Fattura fornitore insoluta",
        pretext="Finto sollecito di pagamento da un fornitore.",
        audiences={"finance", "support"},
        difficulty="medium",
        sender_name="Amministrazione Fornitori",
        sender_local="billing",
        landing="document",
        subject="Sollecito: fattura n. 2024-{deadline} in scadenza",
        body=(
            "Spettabile ufficio contabilita',\n\n"
            "risulta ancora da saldare la fattura n. 2024-{deadline}. Per evitare "
            "la sospensione del servizio, verificate i dettagli e procedete al "
            "pagamento tramite il portale fornitori:\n\n   {link}\n\n"
            "Distinti saluti,\n{sender_name}"
        ),
        red_flags=(
            "Numero di fattura che non trovi nei tuoi registri",
            "Minaccia di sospensione del servizio",
            "Portale di pagamento su {spoof_domain}",
        ),
        teaching="I pagamenti si validano con i dati del fornitore gia' in anagrafica, mai da un link nel sollecito.",
    ),
    Scenario(
        id="exec-ceo",
        name="Richiesta urgente del CEO (BEC)",
        pretext="Business E-mail Compromise: finta richiesta riservata dal vertice.",
        audiences={"finance", "exec", "support"},
        seniority={"manager", "exec"},
        difficulty="hard",
        sender_name="Direzione {brand}",
        sender_local="ad",
        landing="document",
        subject="Riservato - serve il tuo aiuto, sei in ufficio?",
        body=(
            "Ciao {first_name},\n\n"
            "sono in riunione e non posso telefonare. Ho bisogno che tu segua una "
            "pratica urgente e riservata prima di fine giornata. Confermami che sei "
            "disponibile e apri il documento con le istruzioni:\n\n   {link}\n\n"
            "Conto su di te, grazie.\n{sender_name}"
        ),
        red_flags=(
            "Tono confidenziale e riservato che scoraggia le verifiche",
            "Impossibilita' dichiarata di telefonare",
            "Mittente dal dominio {spoof_domain}, simile ma non uguale a {brand}",
            "Urgenza 'entro fine giornata'",
        ),
        teaching="Richieste urgenti e riservate dal vertice vanno verificate su un canale diverso (telefono interno).",
    ),
    Scenario(
        id="shared-doc",
        name="Documento condiviso",
        pretext="Finta condivisione di un documento su cloud (SharePoint/Drive).",
        audiences={"generic", "sales", "developer", "support"},
        difficulty="medium",
        sender_name="{brand} Documenti",
        sender_local="no-reply",
        landing="login",
        subject="{first_name}, un documento e' stato condiviso con te",
        body=(
            "Ciao {first_name},\n\n"
            "un collega ha condiviso con te il documento \"Budget_Q3_riservato.xlsx\". "
            "Il file e' disponibile per la revisione fino al {deadline}.\n\n"
            "Apri il documento:\n   {link}\n\n"
            "Questa e' una notifica automatica, non rispondere.\n{sender_name}"
        ),
        red_flags=(
            "Mittente generico 'no-reply' e notifica 'automatica'",
            "Nome file allettante e 'riservato'",
            "Il link porta a {spoof_domain}, non al cloud aziendale",
            "Richiesta di login per vedere il file",
        ),
        teaching="Le condivisioni reali si aprono dal portale cloud ufficiale: controlla il dominio prima di autenticarti.",
    ),
    Scenario(
        id="delivery",
        name="Consegna pacco in sospeso",
        pretext="Finta notifica di corriere con spedizione bloccata.",
        audiences={"generic"},
        difficulty="easy",
        sender_name="Spedizioni {brand}",
        sender_local="tracking",
        landing="document",
        subject="La tua spedizione e' in attesa di conferma",
        body=(
            "Gentile cliente,\n\n"
            "non e' stato possibile consegnare un pacco a te indirizzato. "
            "Conferma l'indirizzo entro il {deadline} per riprogrammare la "
            "consegna:\n\n   {link}\n\n"
            "Servizio Spedizioni\n{sender_name}"
        ),
        red_flags=(
            "Saluto generico 'Gentile cliente'",
            "Non aspettavi nessuna consegna",
            "Link di 'conferma indirizzo' verso {spoof_domain}",
        ),
        teaching="Le spedizioni si verificano sul sito ufficiale del corriere con il codice di tracking.",
    ),
)

SCENARIOS_BY_ID: dict[str, Scenario] = {s.id: s for s in SCENARIOS}


def pick_scenario(recipients: list[Recipient], context: str,
                  forced_id: str | None = None) -> Scenario:
    """
    Choose the most fitting scenario for one segment of recipients.

    Args:
        recipients (list[Recipient]): People in the segment (at least one).
        context (str): Campaign-wide context keyword (may be empty).
        forced_id (str | None): If set, always return this scenario.
    Returns:
        Scenario: The chosen pretext.
    Raises:
        KeyError: When `forced_id` is not a known scenario id.
    """
    if forced_id:
        return SCENARIOS_BY_ID[forced_id]
    sample = recipients[0]
    ranked = sorted(
        SCENARIOS,
        key=lambda s: (s.fits(sample, context), -SCENARIOS.index(s)),
        reverse=True,
    )
    return ranked[0]
