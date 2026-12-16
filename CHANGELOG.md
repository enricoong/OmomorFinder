# Changelog

Tutte le modifiche rilevanti del progetto sono documentate in questo file.

Il formato segue [Keep a Changelog](https://keepachangelog.com/it-IT/1.1.0/)
e il progetto adotta il [Semantic Versioning](https://semver.org/lang/it/):

- **MAJOR** (`2.0.0`): cambi incompatibili (opzioni CLI rimosse/rinominate, formato JSON/CSV cambiato);
- **MINOR** (`1.1.0`): nuove funzionalità retro-compatibili (nuovi fuzzer, nuove fonti, nuove opzioni);
- **PATCH** (`1.0.1`): correzioni di bug e ritocchi che non cambiano l'interfaccia.

## [Unreleased]

## [1.6.0] - 2026-12-16

### Changed
- **Cattura dati attiva di default** nella landing: `capture_credentials` ora è
  `true`, così la tabella "Submitted Data" di Gophish si popola (chi invia +
  campi non-password). La **password** NON viene salvata salvo opt-in.

### Added
- `--capture-passwords` (salva anche la password digitata) e `--no-capture`
  (non registra nulla, stile awareness).

### Notes
- Gophish fotografa la landing alla creazione della campagna: dopo aver cambiato
  pagina o cattura, **ri-esegui `--create-campaign`** per ricreare la campagna.

## [1.5.1] - 2026-12-16

### Fixed
- `--create-campaign` dava `HTTP 400: Invalid JSON structure` perché inviava
  `launch_date: ""` a Gophish (che non lo decodifica in una data). Ora il campo
  è omesso: Gophish lo interpreta come "adesso" e, con il profilo che non
  consegna, la campagna si attiva e la landing è servita senza alcun invio.

## [1.5.0] - 2026-12-16

### Added
- `omomorfinder campaign --create-campaign`: crea la campagna in Gophish con un
  profilo SMTP che **non consegna** (host locale morto, porta 1), così la landing
  page viene **servita** e i click sono tracciati, ma **nessuna e-mail può partire**.
  L'output stampa il **link della/e landing page** da visitare.
- `--phish-url` per l'indirizzo base del phishing server usato nei link landing
  (default: `http://<host di GOPHISH_URL>`).
- Timeout dei servizi esterni: budget di **5 minuti** (default) per
  VirusTotal/AbuseIPDB; allo scadere si fermano e la scansione prosegue col resto.
  `--wait-limit SECONDI` per modificarlo, `--disable-wait-limit` per toglierlo.

### Changed
- `--from-scan` ora accetta un file, una **cartella** (usa la scansione più recente)
  o un glob, con fallback automatico sul nome sanitizzato (dot→underscore): basta
  `--from-scan risultati`.
- Output della campagna più sobrio: un solo avviso "simulazione didattica",
  rimossi i banner e i promemoria ripetuti.

## [1.4.0] - 2026-12-16

### Added
- **Sottocomando `omomorfinder campaign`**: integrazione nativa con
  [Gophish](https://getgophish.com) per *predisporre* (staging) una campagna di
  phishing-awareness su un dominio lookalike trovato dallo scanner. Genera e-mail
  mirate per segmento (reparto/seniority), una landing page e gli oggetti Gophish,
  e con `--push` li carica su un Gophish in esecuzione per poterli rivedere e
  screenshottare.
  - `--from-scan FILE` riusa brand e domini lookalike da un JSON di scansione;
    in alternativa `--spoof` / `--brand-domain`.
  - `--landing-style login|awareness`: pagina di login realistica (default) o
    pagina di debrief educativa; `--landing FILE` per una pagina personalizzata.
  - `-r FILE` destinatari da file (una e-mail per riga o CSV); senza, un gruppo
    campione su `example.com`. `-o DIR` esporta template/landing/gruppi + anteprime.
  - `--check` verifica connessione e API key; `--list-scenarios` elenca i pretesti.
- Guida `docs/GOPHISH.md` al flusso "prepara e screenshotta".

### Security
- **Nessun invio, nessun lancio, nessuna raccolta dati, per costruzione**: non
  esiste alcun client SMTP; il client REST Gophish non conosce la collezione
  `/api/campaigns/` (creare una campagna = invio), quindi può solo caricare
  template, landing page e gruppi; la landing ha sempre `capture_credentials` e
  `capture_passwords` a `false`. Pensato per test interni autorizzati.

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
