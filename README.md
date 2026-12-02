# OmomorFinder

Strumento da terminale che, dato il **dominio** di un'azienda (es. `example.com`, non un URL),
trova i **domini omomorfi / lookalike** (omoglifi Unicode, IDN, typo, bitsquatting, combosquatting,
cambio TLD, brand usato nei sottodomini), scopre quelli già registrati e assegna a ciascuno un
**indice di pericolosità 0-100** con il **perché**, punto per punto, e una categoria:

| Categoria    | Significato |
|--------------|-------------|
| `MALICIOUS`  | presente in feed di phishing, rilevato da VirusTotal/urlscan, login + brand/logo/contenuto clonato, oppure sottodominio che imita il brand già segnalato |
| `SUSPICIOUS` | molti segnali di rischio (registrazione recente, MX attivo, logo simile, sottodomini "login"...) |
| `PARKED`     | pagina parcheggiata / in vendita / pagina di default: rischio latente |
| `COMPETITOR` | contenuto semanticamente simile ma senza brand né login |
| `DEFENSIVE`  | dominio dell'azienda stessa: sito nazionale ufficiale o registrazione difensiva (vedi [Domini del brand](#domini-del-brand-siti-nazionali-ufficiali)) |
| `REGISTERED` | registrato, pochi segnali |
| `UNVERIFIED` | stato DNS non determinabile (TLD wildcard / timeout) |
| `AVAILABLE`  | libero: candidato per una registrazione difensiva |

Livelli di pericolosità: **80+ CRITICAL**, **60+ HIGH**, **40+ MEDIUM**, **20+ LOW**, sotto 20 INFO.

## Installazione

Requisiti: **Linux**, **Python ≥ 3.11**, `git`, `bash`. Le librerie Python vengono installate in un
ambiente virtuale privato (`.venv`, nella cartella del progetto).
Non serve attivarlo: il comando `omomorfinder` usa `.venv` da solo.

### 1. Pacchetti di sistema (per famiglia di distribuzione)

| Famiglia | Distribuzioni | Comando |
|----------|---------------|---------|
| **Debian-based** | Kali, Debian 12+, Ubuntu 24.04+, Mint, Parrot | `sudo apt install python3 python3-venv git` |
| **Fedora/RHEL-based** | Fedora | `sudo dnf install python3 python3-pip git` |
| | RHEL / Rocky / Alma 9 (Python 3.9 di serie) | `sudo dnf install python3.11 python3.11-pip git` |
| **Arch-based** | Arch, Manjaro, EndeavourOS, BlackArch | `sudo pacman -S --needed python python-pip git` |
| **openSUSE** | Tumbleweed | `sudo zypper install python3 python3-pip git` |
| | Leap 15 (Python 3.6 di serie) | `sudo zypper install python311 python311-pip git` |
| **Alpine** | Alpine (solo profili fast/standard) | `sudo apk add python3 py3-pip git bash` |

Su Ubuntu 22.04 (Python 3.10) installare `python3.11 python3.11-venv`.
Se il Python predefinito è più vecchio di 3.11, indicare all'installer quello nuovo con la
variabile `PYTHON` (es. `PYTHON=python3.11 bash install.sh`).

### 2. Installer

```bash
git clone https://github.com/enricoong/omomorfinder.git OmomorFinder && cd OmomorFinder
bash install.sh                 # menu: automatica, automatica + deep, manuale
bash install.sh --auto          # automatica, senza domande (anche -y)
bash install.sh --deep          # automatica, con i componenti --deep (screenshot, OpenCV, NLP)
bash install.sh --manual        # chiede conferma a ogni passaggio
bash install.sh -v --auto       # mostra anche ogni comando e il suo output
bash install.sh --uninstall     # rimuove launcher, .venv, cache e dataset
```

Senza opzioni l'installer elenca cosa farà e propone tre modalità:

| Modalità | Cosa fa |
|----------|---------|
| **1 Automatica** (predefinita) | riusa `.venv` o lo crea, installa i pacchetti base (~60 MB), crea il comando `omomorfinder`, aggiorna `PATH`, scarica i dataset e crea il modello delle chiavi API, senza domande (al massimo la password di `sudo`, solo se manca il supporto venv) |
| **2 Automatica + deep** | come la 1, più screenshot, OpenCV e NLP multilingue (~1,5 GB, alcuni minuti) |
| **3 Manuale** | chiede conferma prima di ogni passaggio |

Durante l'installazione una **barra di avanzamento** con percentuale indica il passo corrente
(es. `███████░░░░  42%  4/7`) e le operazioni lunghe mostrano uno spinner con il tempo trascorso.
I comandi eseguiti e il loro output finiscono in `~/.cache/omomorfinder/install.log`; se un
passaggio fallisce, vengono mostrate le ultime righe del suo output. Con `-v` comandi e output
compaiono anche a schermo.

L'installer riconosce la famiglia dal gestore di pacchetti (`apt`, `dnf`, `pacman`, `zypper`, `apk`)
e segue 7 passi:

1. controlla sistema, famiglia e Python (≥ 3.11);
2. verifica che `python -m venv` funzioni; se manca il supporto (tipico di Debian/Kali:
   `python3.X-venv`) propone di installare il pacchetto giusto per la distribuzione;
3. crea `.venv` (o riusa quello esistente, o ricrea quello rotto) e verifica che sia isolato e abbia pip;
4. installa le dipendenze e controlla che si importino;
5. chiede se installare la modalità `--deep` (~1,5 GB: OpenCV, Playwright + Chromium headless, PyTorch CPU);
6. crea il comando `omomorfinder` in `~/.local/bin` e, se serve, lo aggiunge al `PATH`
   (`~/.zshrc` o `~/.bashrc`; con fish: `fish_add_path ~/.local/bin`);
7. scarica i dataset, crea il modello delle chiavi API e fa un self-test.

### Aggiornare

```bash
cd OmomorFinder && git pull     # scarica l'ultima versione
bash install.sh --auto          # solo se è cambiato pyproject.toml (nuove dipendenze)
```

`.venv`, dataset, cache e chiavi API (`~/.config/omomorfinder/.env`) non sono versionati:
`git pull` non li tocca.

### 3. Modalità `--deep` fuori da Debian

Su Debian-based Playwright installa da solo le librerie di sistema di Chromium. Sulle altre
famiglie va fatto a mano (se uno screenshot fallisce, l'errore di Playwright indica la libreria mancante):

| Famiglia | Librerie per Chromium headless |
|----------|--------------------------------|
| Fedora/RHEL | `sudo dnf install nss atk at-spi2-atk cups-libs libdrm libxkbcommon libXcomposite libXdamage libXrandr mesa-libgbm pango alsa-lib` |
| Arch | `sudo pacman -S --needed nss at-spi2-core cups libdrm libxkbcommon libxcomposite libxdamage libxrandr mesa pango alsa-lib` |
| openSUSE | `sudo zypper install mozilla-nss libatk-1_0-0 libatk-bridge-2_0-0 libcups2 libdrm2 libxkbcommon0 libXcomposite1 libXdamage1 libXrandr2 libgbm1 libpango-1_0-0 libasound2` |
| Alpine | non supportata (PyTorch e Playwright non distribuiscono pacchetti per musl) |

### Alternativa: pipx

```bash
pipx install "git+https://github.com/enricoong/omomorfinder.git@v1.5.0"
pipx install "omomorfinder[deep] @ git+https://github.com/enricoong/omomorfinder.git"
omomorfinder --setup
```

### Problemi comuni

| Messaggio | Causa e soluzione |
|-----------|-------------------|
| `The virtual environment (.venv) is missing` | `.venv` è stato cancellato o la cartella è stata sostituita (`.venv` non è versionato): rilanciare `bash install.sh` |
| `The project folder ... was moved or deleted` | la cartella è stata spostata: rilanciare `bash install.sh` dalla nuova posizione |
| `cannot load OmomorFinder` / `missing Python package` | `.venv` incompleto, creato per un Python aggiornato nel frattempo, o comando lanciato con il Python di sistema: rilanciare `bash install.sh` (ricrea `.venv`) |
| `externally-managed-environment` | è stato usato `pip install` fuori da `.venv`: usare l'installer |

### Chiavi API

Facoltative, in `~/.config/omomorfinder/.env` (oppure `.env` nella cartella corrente):

```ini
VT_API_KEY=...          # VirusTotal (free: 4 req/min)
ABUSEIPDB_API_KEY=...   # AbuseIPDB (free: 1000/giorno)
URLSCAN_API_KEY=...     # urlscan.io (facoltativa)
GOPHISH_URL=...         # Gophish admin (default https://localhost:3333), per 'campaign --push'
GOPHISH_API_KEY=...     # Gophish API key (Account Settings), per 'campaign --push/--launch'
```

## Uso

```bash
omomorfinder example.com                    # profilo standard
omomorfinder example.it --deep --detail 10  # analisi completa con screenshot
omomorfinder example.com --fast --tlds all  # solo generazione + DNS, tutti i TLD IANA
omomorfinder example.com --all              # mostra la pericolosità di OGNI dominio analizzato
omomorfinder example.com -o risultati       # salva JSON, CSV e il report dettagliato (.md)
omomorfinder example.com --skip vt          # senza VirusTotal anche con la chiave: molto più veloce
omomorfinder example.com example.it         # più domini, uno dopo l'altro, con riepilogo finale
omomorfinder -f domini.txt -o risultati     # domini da file (uno per riga, '#' per i commenti)
omomorfinder example.com --no-activity      # nasconde il pannello dei comandi in esecuzione
omomorfinder example.com --trusted example.it,example.de   # domini che sai essere dell'azienda
omomorfinder --help
```

**Escludere servizi esterni.** `--skip` accetta `vt`, `abuseipdb`, `urlscan`, `ct`, `whois`
(separati da virgola): il servizio non viene contattato anche se la chiave API è configurata, e la
riga dei servizi lo indica come `off: skipped`. VirusTotal è il più lento (quota gratuita di 4
richieste al minuto): `--skip vt` accorcia la scansione di diversi minuti; in alternativa
`--vt-limit N` lo usa solo sui N domini più pericolosi.

**Più domini.** Si possono indicare più domini e/o un file con `-f`; vengono analizzati **uno alla
volta** (in parallelo moltiplicherebbero le richieste verso gli stessi servizi) e alla fine una
tabella riassume, per ciascuno, domini malevoli, sospetti, registrati, del brand e la minaccia
principale. Se il file contiene righe non valide, vengono elencate tutte e non parte nessuna scansione.

**Report dettagliato.** Con `-o CARTELLA` vengono salvati, per ogni dominio analizzato:
`<dominio>-<data>.json` (dati completi), `.csv` (una riga per dominio) e **`.md`**, un report in
Markdown leggibile con qualsiasi editor e ben impaginato su GitHub: target, servizi, riepilogo per
categoria e livello, tabella delle minacce, **scheda completa di ogni minaccia** (dati osservati e
scomposizione del punteggio), domini del brand con la prova di proprietà, lookalike liberi e
raccomandazioni con gli elenchi completi. Il testo che proviene dai siti analizzati (titoli, URL) è
reso innocuo, così una pagina malevola non può inserire link o HTML nel report.
`--format md` salva solo il report.

L'input deve essere un dominio: `https://...`, percorsi, porte, indirizzi IP e TLD inesistenti
vengono rifiutati con un messaggio chiaro. Un host (`login.example.com`) viene ridotto al suo
dominio registrabile (`example.com`).

Durante l'analisi il pannello **live commands** mostra, in tempo reale, il comando equivalente
di ciò che il programma sta facendo in background (`dig`, `whois`, `curl` verso RDAP/crt.sh/API,
`chromium --headless`), con i contatori per tipo. Le chiavi API sono sempre oscurate (`***`).

Nell'output finale ogni dominio ha:
- la barra di **pericolosità** con punteggio e livello;
- la colonna **Why** con i motivi principali (es. `+35 listed in OpenPhish`,
  `+20 brand used in subdomain poste.it.verifica-conto.com`);
- nelle schede di dettaglio, la scomposizione completa del punteggio, i sottodomini trovati
  e i dati osservati (IP, NS, MX, SPF/DMARC, registrar, pagina, logo).

**Posta elettronica dei lookalike.** Un record MX dice solo che il dominio *riceve* posta; per
lo spoofing conta la capacità di *inviarla*. Per ogni lookalike registrato vengono letti SPF e
DMARC: un SPF che autorizza mittenti (`include:`, `ip4:`, `mx`...) aggiunge punti ("ready to send
e-mail"), un DMARC pubblicato ancora un po' (la posta passa i controlli dei destinatari); al
contrario `v=spf1 -all` toglie punti e un dominio "blindato" (nessun MX, SPF `-all`, DMARC
`p=reject`), tipico delle registrazioni difensive, ne toglie di più.

## Simulazione di campagne di phishing (awareness)

> ⚠️ **Solo simulazione didattica.** Il sottocomando `campaign` **non invia alcuna e-mail**: genera
> l'oggetto e il corpo dei messaggi, una landing page e i file importabili in [Gophish](https://getgophish.com/).
> Serve a preparare test di *security awareness* interni e autorizzati, per formare il personale a
> riconoscere il phishing. Nel pacchetto non esistono client SMTP né chiamate di invio a Gophish.

Partendo dall'elenco dei destinatari e dal contesto della campagna, OmomorFinder sceglie per ogni
**segmento di pubblico** il pretesto più adatto (busta paga per l'amministrazione, scadenza password
per l'IT, richiesta urgente del vertice — BEC — per i dirigenti…) e produce un'e-mail mirata. Se i
destinatari appartengono a reparti diversi, vengono mostrate e-mail diverse, una per segmento.

```bash
omomorfinder campaign --list-scenarios                       # elenca i pretesti disponibili
omomorfinder campaign -r persone.csv --brand-domain example.com
omomorfinder campaign -r persone.txt --from-scan scan.json --context finance
omomorfinder campaign -r persone.csv --brand-domain example.com --scenario exec-ceo -o campagna
```

**Destinatari.** Un file con un'e-mail per riga, oppure un CSV (anche con `;`) con colonne opzionali:

```
email,first_name,last_name,department,seniority,position
mario.rossi@example.com,Mario,Rossi,amministrazione,impiegato,Contabile
```

Il **reparto** (anche in italiano: `amministrazione`, `informatica`, `risorse umane`, `direzione`…)
determina la segmentazione; la **seniority** (`impiegato`/`responsabile`/`dirigente`) serve ai
pretesti rivolti ai ruoli apicali. Senza colonne, i destinatari si raggruppano sul `--context` della
campagna; il nome viene dedotto dalla parte locale dell'indirizzo quando manca.

**Domini lookalike.** Con `--from-scan scan.json` (il JSON prodotto da `omomorfinder -o`/`--json`) la
campagna riusa i domini lookalike già trovati — prima i più pericolosi — come mittente e host del
link, così il test è realistico. In alternativa si indicano a mano con `--spoof dominio1,dominio2`.

**Cosa viene generato.** Per ogni segmento: mittente falsificato, oggetto, corpo (anteprima con un
nome reale e versione con le variabili Gophish `{{.FirstName}}`/`{{.URL}}`), i **segnali** che un
dipendente dovrebbe riconoscere e la **lezione** di awareness. Con `-o CARTELLA` vengono scritti i
file importabili in Gophish (`email_templates.json`, `landing_page.json`, `groups.json`,
`campaigns.json`), le anteprime `.html`/`.txt` e la landing page. La landing predefinita è una
**pagina educativa** ("questo era un test") che non imita un login e non raccoglie password
(`capture_passwords: false`).

**Integrazione diretta con Gophish.** Invece di importare i file a mano, OmomorFinder può caricarli
nel tuo [Gophish](https://getgophish.com/) via API. Imposta `GOPHISH_URL` (default
`https://localhost:3333`) e `GOPHISH_API_KEY` (dalla pagina *Account Settings* di Gophish), poi:

```bash
omomorfinder campaign --check                               # verifica la connessione
omomorfinder campaign -r persone.csv --from-scan scan.json --push   # carica landing+template+gruppi
omomorfinder campaign -r persone.csv --from-scan scan.json --push \
             --launch --smtp-name "Lab SMTP" --landing-url http://<ip-kali>   # avvia l'invio
```

`--push` carica la pagina, i template e i gruppi (e li aggiorna se li riesegui): **non invia nulla**.
`--launch` crea la campagna in Gophish, che fa partire le e-mail: richiede un profilo SMTP esistente
(`--smtp-name`, che crei tu in Gophish — OmomorFinder non gestisce credenziali di posta) e **chiede
conferma** prima di inviare; senza terminale interattivo e senza `-y` non invia. Il certificato
self-signed dell'admin è accettato di default (`--verify-tls` per verificarlo). Guida completa a
Gophish e al flusso di lavoro: [docs/GOPHISH.md](docs/GOPHISH.md).

## Domini del brand (siti nazionali ufficiali)

Un sito nazionale ufficiale (es. `lavazza.it` per `lavazza.com`) ha login, logo e testo del brand:
esattamente come un sito di phishing. Per non segnalarlo come minaccia il programma cerca **prove
di proprietà che un impostore non può falsificare**; basta una sola prova per classificarlo
`DEFENSIVE` ("owned by the brand"), con il punteggio ridotto del 90%:

| Prova | Perché è affidabile |
|-------|---------------------|
| La homepage del target lo elenca tra le versioni linguistiche/nazionali (`<link rel="alternate" hreflang>`) o vi rimanda con un link assoluto (selettore del paese) | solo l'azienda può modificare il proprio sito |
| Reindirizza a un sito con il nome del brand elencato dal target (es. `lavazza.us` → `lavazzausa.com`) | la destinazione è garantita dal target |
| Il suo certificato TLS valido copre anche il dominio del target, o quello del target copre lui | una CA non rilascia certificati per domini altrui |
| Certificato OV/EV intestato alla stessa società del target | l'organizzazione è verificata dalla CA |
| Dichiarato con `--trusted` | lo dichiari tu |

Restano anche gli indizi già presenti (redirect al target, stesso intestatario, NS sul dominio
del target, stesso registrar di brand protection), che riducono il punteggio del 75%.
Se un dominio del brand compare comunque in un feed di phishing viene segnalato come
**possibilmente compromesso**.

**Limiti (stime, non certezze):**
- si analizza solo la homepage del target: un sito nazionale non linkato da lì, con certificato DV
  (es. Let's Encrypt, senza nome della società) e senza altri indizi, resta classificato in base al
  contenuto: in quel caso indicalo con `--trusted` (accetta anche `@file` con un dominio per riga);
- se il target blocca le richieste automatiche, i suoi link non sono disponibili;
- con `--proxy` la lettura dei certificati è disattivata, perché una connessione diretta
  aggirerebbe il proxy.

## Pipeline

```
dataset ─► [profilo target ∥ generazione (thread) ∥ download CT] ─► DNS
        ─► [RDAP/WHOIS ∥ web+loghi+certificati ∥ CT/urlscan ∥ sottodomini ∥ AbuseIPDB ∥ VirusTotal]
        ─► NLP ─► screenshot (deep) ─► score finale
```

Gli stadi tra parentesi quadre girano **in parallelo**, perché ciascuno usa solo dati già
disponibili (la generazione richiede solo il nome del target; sottodomini e AbuseIPDB solo le
risposte DNS). Ogni servizio esterno mantiene il proprio ritmo per host, quindi il parallelismo
accorcia la scansione **senza aumentare la frequenza delle richieste verso nessun server**.

VirusTotal (gratuito: 4 richieste/minuto, quindi ~15 s per dominio) è il collo di bottiglia:
invece di attendere la fine dell'analisi, consuma la quota mentre l'arricchimento è ancora in
corso, inviando a ogni turno il dominio più pericoloso noto in quel momento (prima solo quelli
con punteggio ≥ 40, poi tutti); salta i domini del brand e quelli già confermati dai feed.
Con `--vt-limit N` scegli quanti domini inviare (25 di default ≈ 6-7 minuti di quota).

Ogni stadio lavora solo sui domini sopravvissuti allo stadio precedente: migliaia di permutazioni
diventano poche decine di analisi costose.

| Tecnica | Dettagli |
|---------|----------|
| Generazione | 16 fuzzer, omoglifi da `confusables.txt` Unicode, validazione IDNA2008/UTS-46, scarto delle etichette mixed-script (non registrabili) |
| Similarità | "scheletro visivo" (confusables + leetspeak + `rn→m`), Damerau-Levenshtein, Jaro-Winkler, fattore TLD |
| Sottodomini | host già visti in CT e nei feed, rilevamento wildcard DNS, sonda DNS di etichette sensibili (`login`, `secure`, `webmail`, `pay`, il brand...), host che imitano il brand (`brand.it.dominio-qualsiasi.com`) |
| DNS | dnspython asincrono, NS-first, rilevamento TLD wildcard, retry dei timeout, SPF/DMARC |
| Registrazione | RDAP via bootstrap IANA (+ RDAP del registrar); WHOIS porta 43 solo per i ccTLD senza RDAP |
| Threat intel | VirusTotal v3, AbuseIPDB v2, crt.sh, urlscan.io, feed OpenPhish / URLhaus / Phishing Army / Phishing.Database |
| Contenuti | HTML scaricato **senza eseguire JavaScript**, limiti di dimensione/tempo; form di login, form verso host esterni, redirect JS, offuscamento, parking, pagine di blocco dei web filter |
| Immagini | pHash DCT + dHash (numpy), hash favicon Shodan (mmh3), SHA-256 copie esatte; ORB OpenCV e screenshot in `--deep` |
| NLP | TF-IDF multilingue, lessico phishing IT/EN; embedding `paraphrase-multilingual-MiniLM-L12-v2` in `--deep` |

## Cortesia verso i servizi (niente rate limit, niente DoS)

- rate limiter per host (intervallo minimo + jitter + concorrenza massima), regole dedicate per
  VirusTotal (derivata dalla quota), crt.sh e RDAP; back-off esponenziale e `Retry-After`;
- **WHOIS senza ban**: il server WHOIS di ogni TLD si ricava da una tabella interna o dal database
  IANA via HTTPS (mai da `whois.iana.org` sulla porta 43); una sonda iniziale rileva se la rete
  blocca la porta 43; il ritmo è **adattivo** (raddoppia l'intervallo e fa una pausa ai primi
  segnali di limitazione, poi riaccelera); al massimo `--whois-limit` query per server, iniziando
  dai domini più rilevanti; risposte in cache per 24 h;
- crt.sh e WHOIS hanno un circuit breaker: un servizio in difficoltà viene lasciato in pace;
- coalescenza delle richieste identiche e cache a due livelli (RAM + SQLite in `~/.cache/omomorfinder`).

## Struttura del codice

Il codice è diviso in tre livelli: **raccolta dei dati** (rete, DNS, dataset), **analisi**
(uno stadio della pipeline per modulo) e **presentazione** (terminale e file). I moduli di un
livello usano solo quelli del livello precedente e i modelli dati comuni (`models.py`).

| Livello | Modulo | Responsabilità |
|---------|--------|----------------|
| ingresso | `cli.py` | opzioni, validazione dei domini, `ScanSession` (una esecuzione, uno o più domini), `--setup` |
| | `config.py`, `models.py` | configurazione (`Settings`, TTL, limiti per host) e dataclass condivise (`Candidate`, `PageInfo`, …) |
| raccolta | `net.py`, `cache.py`, `activity.py` | client HTTP cortese (limiti per host, retry, coalescenza), cache RAM + SQLite, feed dei comandi equivalenti |
| | `dnsresolve.py`, `registration.py`, `whois.py` | DNS asincrono, RDAP, WHOIS adattivo |
| | `intel.py`, `resources.py`, `tlscert.py` | VirusTotal/AbuseIPDB/urlscan/crt.sh, dataset esterni, certificati TLS |
| analisi | `pipeline/scanner.py` | ordine degli stadi: `_discover` → `_analyse` → `_finish` |
| | `pipeline/*.py` | uno stadio per modulo: `target`, `discovery`, `dns_sweep`, `enrichment`, `subdomains`, `mail`, `reputation`, `analysis`; `context.py` contiene il contesto condiviso |
| | `generator.py`, `similarity.py` | permutazioni e somiglianza visiva dei nomi |
| | `content.py`, `visual.py`, `nlp.py`, `mailsec.py` | analisi di pagine, immagini, testo, SPF/DMARC |
| giudizio | `scoring.py` | segnali di pericolo (una funzione per gruppo), punteggio, livello e categoria |
| | `ownership.py` | "il dominio è del brand?": prove (non falsificabili) e indizi |
| presentazione | `observed.py`, `advice.py` | dati osservati e raccomandazioni, **condivisi** da terminale e report |
| | `ui/` | `theme`, `widgets`, `live` (progresso + comandi live), `render` (report a terminale) |
| | `report.py`, `report_md.py` | export JSON/CSV e report Markdown |
| simulazione | `phishing/` | sottocomando `campaign` (indipendente dallo scanner): `scenarios` (libreria dei pretesti), `recipients`, `campaign` (segmentazione + riempimento template), `landing`, `gophish` (payload + export su file), `gophish_api` (client REST per `--push`/`--launch`), `render`, `cli` |

Ogni modulo, classe e funzione ha una docstring (in inglese) con descrizione, input e output.

### Dove intervenire

| Per… | Modifica |
|------|----------|
| aggiungere o tarare un **segnale di pericolo** | una funzione `(candidate, target) -> list[ScoreItem]` in `scoring.py`, aggiunta alla tupla `SIGNALS` (l'ordine è quello mostrato) |
| cambiare le **regole delle categorie** | `Scorer.classify` in `scoring.py` (la prima regola vera vince) |
| riconoscere nuove **prove di proprietà** | `OwnershipChecker.proof` (non falsificabili) o `.hints` (indizi) in `ownership.py` |
| aggiungere una **tecnica di generazione** | un fuzzer in `generator.py` (`DomainGenerator.FUZZERS`) |
| aggiungere un **servizio esterno** | un client in `intel.py` con limite per host in `config.build_rate_rules`, uno stadio in `pipeline/`, la voce in `config.SKIPPABLE` per `--skip` |
| mostrare un **nuovo dato** di un dominio | `observed.candidate_facts`: compare sia nelle schede a terminale sia nel report |
| aggiungere una **raccomandazione** | `advice.build_recommendations` |
| cambiare l'**ordine degli stadi** o il parallelismo | `pipeline/scanner.py` |
| aggiungere un **pretesto di phishing** (simulazione) | un `Scenario` nella tupla `SCENARIOS` di `phishing/scenarios.py` |
| cambiare **cosa si carica su Gophish** | i costruttori di payload in `phishing/gophish.py` (usati sia dall'export su file sia dal push via API) |

## Sviluppo

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # aggiungere ,deep per lavorare sulle funzioni --deep
pytest                           # test offline (nessun traffico di rete)
ruff check .                     # lint
```

I test non usano la rete: costruiscono `Candidate` e `TargetProfile` a mano e verificano
punteggi, categorie, parser (RDAP/WHOIS, HTML), generazione, report e opzioni della CLI.
Ogni nuovo segnale o regola va accompagnato da un test in `tests/`.

`.gitignore` esclude ambienti virtuali, build, chiavi API (`.env`) e i risultati delle scansioni,
che possono contenere dati sui target. `.gitattributes` forza i fine riga LF, così `install.sh`
funziona su Kali anche se il repository viene modificato da Windows.

## Versioni e rilascio

Il progetto segue il [Semantic Versioning](https://semver.org/lang/it/) (`MAJOR.MINOR.PATCH`,
dettagli in `CHANGELOG.md`). La versione è definita **solo** in `omomorfinder/__init__.py`
(`__version__`): `pyproject.toml`, `--version`, lo User-Agent e l'export JSON la leggono da lì.

Per pubblicare una nuova versione:

1. aggiornare `__version__` in `omomorfinder/__init__.py`;
2. spostare le voci di `## [Unreleased]` in una nuova sezione `## [X.Y.Z] - AAAA-MM-GG` di `CHANGELOG.md`;
3. verificare: `pytest && ruff check .`;
4. commit e tag annotato:
   ```bash
   git commit -am "Release vX.Y.Z"
   git tag -a vX.Y.Z -m "OmomorFinder X.Y.Z"
   git push --follow-tags
   ```
5. (facoltativo) creare i pacchetti distribuibili con `python -m build` → `dist/*.whl` e `dist/*.tar.gz`.

> I punteggi sono indicatori euristici: verificare manualmente prima di qualsiasi azione
> (takedown, blocchi). Usare lo strumento solo su domini per cui si è autorizzati.
