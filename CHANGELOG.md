# Changelog

Tutte le modifiche rilevanti del progetto sono documentate in questo file.

Il formato segue [Keep a Changelog](https://keepachangelog.com/it-IT/1.1.0/)
e il progetto adotta il [Semantic Versioning](https://semver.org/lang/it/):

- **MAJOR** (`2.0.0`): cambi incompatibili (opzioni CLI rimosse/rinominate, formato JSON/CSV cambiato);
- **MINOR** (`1.1.0`): nuove funzionalità retro-compatibili (nuovi fuzzer, nuove fonti, nuove opzioni);
- **PATCH** (`1.0.1`): correzioni di bug e ritocchi che non cambiano l'interfaccia.

## [Unreleased]

## [1.5.0] - 2026-12-02

### Added
- **Integrazione diretta con Gophish** (client REST in `phishing/gophish_api.py`), per pilotare da
  `omomorfinder campaign` un'istanza Gophish in esecuzione (di default `https://localhost:3333`,
  certificato self-signed accettato; chiave da `GOPHISH_API_KEY`, URL da `GOPHISH_URL`):
  - `--check` verifica la connessione ed elenca i profili di invio;
  - `--push` carica landing page, template e gruppi (upsert per nome: rieseguibile); **non invia**;
  - `--launch` crea e avvia le campagne in Gophish (**invia** e-mail): richiede un profilo SMTP
    esistente (`--smtp-name`, creato dall'utente in Gophish) e **chiede conferma**; senza terminale
    interattivo e senza `-y` non invia; `--landing-url` imposta l'host del phishing server;
  - i costruttori dei payload Gophish sono condivisi tra l'export su file e il push via API.
- Guida `docs/GOPHISH.md`: cos'è Gophish, API key, profilo SMTP, flusso scan → `--from-scan` →
  `--push` → `--launch`, DNS/landing e note etiche.

### Changed
- `phishing/gophish.py` espone i costruttori di payload (`template_payload`, `page_payload`,
  `group_payload`, `campaign_payload`) riusati sia dall'export su file sia dall'integrazione API.

## [1.4.0] - 2026-12-02

### Added
- **Simulazione di campagne di phishing** per l'awareness aziendale, nel nuovo sottocomando
  `omomorfinder campaign` (sottopacchetto `phishing/`, indipendente dallo scanner e dalle sue
  dipendenze pesanti). **Non invia alcuna e-mail**: genera solo i contenuti.
  - in base al reparto/contesto di ogni destinatario sceglie il pretesto piu' adatto (libreria
    `scenarios.py`: password IT, MFA, busta paga/welfare HR, fattura, BEC del vertice, documento
    condiviso, consegna pacco) e produce oggetto e corpo mirati, una e-mail per segmento;
  - destinatari da file (una e-mail per riga o CSV con reparto/seniority); `--from-scan` riusa i
    domini lookalike trovati da una scansione come mittente/host del link; `--spoof` per indicarli
    a mano; `--scenario` forza un pretesto; `--list-scenarios` li elenca;
  - mostra i segnali rivelatori e la lezione di awareness per ogni e-mail;
  - `-o` esporta i file importabili in Gophish (template, landing, gruppi, campagne) piu' le
    anteprime HTML/testo. La landing predefinita e' una pagina educativa che non raccoglie password
    (`capture_passwords: false`); nessun client SMTP e nessuna chiamata di invio esistono nel codice.
- `omomorfinder.ui` espone `ResultRenderer`/`LiveReporter`/`SilentReporter` in modo pigro (PEP 562),
  cosi' importare la sola `ui.theme` non trascina la pipeline di analisi.

## [1.3.1] - 2026-12-02

### Changed
- **Qualità del codice e manutenibilità** (nessun cambiamento nei punteggi né nelle categorie,
  verificato su una scansione reale di poste.it):
  - punteggio diviso in funzioni di segnale indipendenti (`SIGNALS` in `scoring.py`); il
    riconoscimento dei domini del brand è nel nuovo modulo `ownership.py` (prove e indizi separati);
  - dati osservati di un dominio in un unico modulo (`observed.py`) usato da terminale e report,
    che ora mostrano le stesse informazioni nello stesso formato;
  - `Scanner.run` diviso nelle fasi `_discover`, `_analyse`, `_finish`; analisi HTML, parser WHOIS e
    report Markdown divisi in funzioni brevi; `ScanSession` nella CLI;
  - i task paralleli della fase di scoperta vengono annullati se un ramo fallisce.
- Il report Markdown non tronca più valori lunghi (MX, SPF, DMARC); il wildcard DNS è mostrato
  insieme ai sottodomini.
- README: mappa dei moduli per livello e guida "Dove intervenire".

## [1.3.0] - 2026-12-02

### Added
- Opzione `--skip vt,abuseipdb,urlscan,ct,whois`: esclude servizi esterni anche con la chiave API
  configurata (stato `off: skipped` nella riga dei servizi; con `whois` nessuna connessione alla porta 43).
- **Postura e-mail dei lookalike**: SPF e DMARC di ogni dominio registrato (in parallelo
  all'arricchimento); punti per SPF che autorizza mittenti e DMARC pubblicato, punti in meno per
  `v=spf1 -all` e per i domini "blindati"; riga *mail auth* nelle schede; il suggerimento per il
  gateway e-mail include i domini con SPF anche senza MX.
- **Più domini per esecuzione**: più argomenti e/o `-f FILE`, analizzati uno alla volta, con
  tabella riassuntiva finale; righe non valide del file segnalate prima di iniziare.
- **Report dettagliato in Markdown** (`.md`) salvato con `-o` insieme a JSON e CSV: tutte le minacce
  con dati osservati e scomposizione del punteggio, domini del brand con la prova, lookalike liberi e
  raccomandazioni complete; testo dei siti analizzati reso innocuo.
- Colonne `spf` e `dmarc` nel CSV.

### Changed
- `--format` ha come predefinito `json,csv,md`; con `--json` e più domini viene stampata una lista.
- Le raccomandazioni sono calcolate in un modulo condiviso (`advice.py`) da terminale e report.
- **Installer meno interattivo**: menu iniziale con modalità *automatica* (predefinita),
  *automatica + deep* e *manuale* (il comportamento precedente), con l'elenco di ciò che verrà fatto;
  nuove opzioni `--auto`, `--manual`, `-v`; `--deep` da solo avvia l'installazione automatica con deep.
- Barra di avanzamento con percentuale per i 7 passi e spinner con tempo trascorso per le operazioni
  lunghe; comandi e output in `~/.cache/omomorfinder/install.log` (a schermo con `-v`), con le ultime
  righe mostrate in caso di errore. La password di `sudo`, se serve, viene chiesta prima del comando.

## [1.2.0] - 2026-12-02

### Added
- **Riconoscimento dei domini del brand** (es. siti nazionali `lavazza.it`, `lavazza.se` per
  `lavazza.com`, prima segnalati come MALICIOUS): link `hreflang` e link assoluti della homepage del
  target, redirect verso siti del brand elencati dal target, certificato TLS condiviso con il target
  o intestato alla stessa società (OV/EV). Riduzione del punteggio del 90% e motivo "owned by the
  brand"; nota "may be compromised" se un dominio del brand compare in un feed.
- Opzione `--trusted LIST|@FILE` per dichiarare domini dell'azienda.
- Installer **multi-distribuzione**: riconosce la famiglia dal gestore di pacchetti (apt, dnf, pacman,
  zypper, apk) e installa il pacchetto giusto per il supporto venv; variabile `PYTHON=` per usare un
  interprete specifico. README con istruzioni per famiglia (Debian, Fedora/RHEL, Arch, openSUSE, Alpine).
- Messaggi chiari quando l'ambiente virtuale manca o non funziona: il launcher distingue `.venv`
  mancante, cartella spostata e `.venv` creato per un Python precedente, e indica come rimediare;
  `python -m omomorfinder` lanciato fuori dal venv spiega il problema invece di mostrare un traceback.

### Changed
- **Scansione più veloce senza aumentare il ritmo verso i server**: profilo del target, generazione
  (in un thread) e download CT in parallelo; sottodomini e AbuseIPDB in parallelo
  all'arricchimento; VirusTotal consuma la quota durante l'analisi, scegliendo a ogni turno il
  dominio più pericoloso, e salta domini del brand e già confermati dai feed.

### Fixed
- `pyproject.toml` includeva solo il pacchetto principale: le installazioni non editable
  (`pipx install .`, `pip install .`, wheel) erano prive di `omomorfinder.pipeline` e `omomorfinder.ui`.

## [1.1.0] - 2026-11-25

### Added
- Pannello **live commands**: durante l'analisi mostra il comando equivalente di ogni operazione
  in background (`dig`, `whois`, `curl`, `chromium --headless`) con contatori per tipo; chiavi oscurate.
  Disattivabile con `--no-activity`.
- Analisi dei **sottodomini** dei lookalike registrati (CT, feed, wildcard DNS, sonda di etichette
  sensibili) e scoperta dei domini che usano il **brand in un sottodominio**
  (es. `brand.it.verifica-conto.com`), con relativi punti e regola di classificazione.
- Colonna **Why** nella tabella dei risultati e livello di pericolosità accanto al punteggio;
  legenda dei livelli nel riepilogo; opzione `--all` per mostrare ogni dominio analizzato.
- Installer interattivo: conferma prima di ogni passaggio importante, verifica reale della creazione
  del venv (con riparazione via `python3-venv`), riuso/ricreazione di `.venv`, aggiunta al `PATH`,
  self-test, opzioni `-y`, `--no-deep`, `--uninstall`. `--setup` chiede conferma per i download pesanti.
- Test per validazione dell'input, feed attività, pacing WHOIS, sottodomini.

### Changed
- L'input deve essere un **dominio**: URL, percorsi, porte, IP, wildcard e TLD inesistenti vengono
  rifiutati prima di iniziare; un host viene ridotto al dominio registrabile.
- **WHOIS senza rate limit**: server ricavato da tabella interna o da IANA via HTTPS (niente più
  query a `whois.iana.org`), sonda di raggiungibilità della porta 43, ritmo adattivo (AIMD) con
  pause e nuovi tentativi invece del blocco del server, budget predefinito 40 query/server.
  Il messaggio "stopped answering (rate limit)" non esiste più; lo stato WHOIS è indicato nella
  riga dei servizi (es. porta 43 bloccata dalla rete).
- Codice riorganizzato in pacchetti: `pipeline/` (uno stadio per modulo) e `ui/`
  (tema, widget, vista live, report); nuovi moduli `activity.py` e `whois.py`.

## [1.0.0] - 2026-11-18

### Added
- Generazione di domini lookalike con 16 tecniche (omoglifi Unicode/IDN, diacritici, whole-script,
  typo da tastiera, bitsquatting, combosquatting IT/EN, cambio TLD) con validazione IDNA2008/UTS-46.
- Scoperta di domini simili da Certificate Transparency (crt.sh) e da feed di phishing
  (OpenPhish, URLhaus, Phishing Army, Phishing.Database).
- Sweep DNS asincrono NS-first con rilevamento dei TLD wildcard, SPF/DMARC del target.
- RDAP tramite bootstrap IANA con fallback WHOIS (porta 43), budget di query e circuit breaker.
- Arricchimento con VirusTotal, AbuseIPDB e urlscan.io (chiavi API facoltative).
- Analisi dei contenuti senza esecuzione di JavaScript: form di login, redirect, offuscamento,
  parking, pagine di blocco dei web filter.
- Confronto visivo di loghi e favicon (pHash/dHash, hash favicon Shodan) e, con `--deep`,
  ORB, screenshot headless e embedding NLP multilingue.
- Indice di rilevanza 0-100 spiegabile e categorie MALICIOUS / SUSPICIOUS / PARKED / COMPETITOR /
  DEFENSIVE / REGISTERED / UNVERIFIED / AVAILABLE.
- Interfaccia da terminale a colori, export opzionale JSON/CSV con `-o`, output JSON su stdout con `--json`.
- Rate limiting per host, back-off, cache a due livelli (RAM + SQLite).
