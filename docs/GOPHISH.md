# Guida a Gophish con OmomorFinder (simulazione, mai lanciata)

> ⚠️ **Solo uso didattico e autorizzato.** Prepara una campagna **solo** per destinatari che hanno
> acconsentito (colleghi/compagni in un test interno) e in un ambiente di laboratorio. Non usare mai
> questi strumenti su persone o aziende terze. Conserva l'autorizzazione scritta del test.

OmomorFinder trova i domini lookalike e genera i contenuti; **Gophish** è il framework su cui la
campagna viene *predisposta*. In questo flusso la campagna **non viene mai lanciata**: si caricano su
Gophish template, landing page e gruppi, se ne raccolgono gli **screenshot** come deliverable, e sarà
l'ente/responsabile a decidere se (e quando) autorizzare la campagna reale.

**Garanzie, nel codice:**
- **nessun invio e-mail** — non esiste alcun client SMTP in OmomorFinder;
- **nessun lancio** — il client REST non conosce la collezione `/api/campaigns/` di Gophish (creare
  quell'oggetto è ciò che fa partire l'invio): può solo caricare template, landing page e gruppi;
- **cattura dati** — di default la landing registra i dati inviati (chi invia + campi non-password),
  così la tabella "Submitted Data" di Gophish si popola; la **password** viene salvata solo con
  `--capture-passwords`, e `--no-capture` disattiva ogni raccolta.

---

## 1. Cos'è Gophish

Server unico con due "facce":

| Componente | Porta di default | A cosa serve |
|------------|------------------|--------------|
| **Admin server** | `https://127.0.0.1:3333` (cert self-signed) | la dashboard e le **API** che OmomorFinder usa |
| **Phishing server** | `http://0.0.0.0:80` | servirebbe le landing page e traccerebbe i click (solo a campagna lanciata) |

OmomorFinder parla con l'**admin** sulla porta 3333.

---

## 2. Avvio e API key

1. Avvia Gophish sulla VM (gira su `:3333`). Al primo avvio stampa in console la **password
   temporanea** dell'utente `admin`.
2. Apri `https://127.0.0.1:3333`, accetta il certificato self-signed, accedi e cambia la password.
3. Vai su **Account Settings** (in alto a destra): copia la **API Key**.

---

## 3. Dire a OmomorFinder dove trovare Gophish

Due variabili d'ambiente (anche da un file `.env` nella cartella corrente o in
`~/.config/omomorfinder/.env`):

```bash
export GOPHISH_URL="https://localhost:3333"      # opzionale, è già il default
export GOPHISH_API_KEY="la-tua-api-key"
```

Verifica subito la connessione (il cert self-signed è accettato di default):

```bash
omomorfinder campaign --check
```

Dovresti vedere `● Gophish reachable at …` con il conteggio di profili SMTP, landing page e template.

---

## 4. Il flusso completo

```bash
# 1) scansiona il dominio aziendale e salva i risultati
omomorfinder esempio.com -o risultati

# 2) prepara la campagna sul lookalike trovato e caricala su Gophish (NON invia)
omomorfinder campaign --from-scan risultati --push

# 3) per vedere la landing servita e fare prove realistiche: crea la campagna con un
#    profilo che NON consegna. Nessuna e-mail parte; l'output stampa il link da visitare.
omomorfinder campaign --from-scan risultati --create-campaign

# dominio/brand espliciti, senza scansione:
omomorfinder campaign --spoof acrne.com --brand-domain acme.com --push
```

Cosa fa ogni opzione:

- `--from-scan PATH` — riusa brand e domini lookalike della scansione. Accetta un file, una **cartella**
  (usa la scansione più recente: basta `--from-scan risultati`) o un glob.
- `--spoof LISTA|@FILE` — dominio/i lookalike da usare come mittente e host del link.
- `--brand-domain` / `--brand` — il dominio legittimo e il nome del brand (dedotti dallo scan se assenti).
- `-r FILE` — destinatari (una e-mail per riga o CSV con colonne
  `email,first_name,last_name,department,seniority,position`). **Senza `-r`**, OmomorFinder usa un
  piccolo **gruppo campione** su `example.com`, così la campagna in Gophish ha comunque un gruppo
  completo da screenshottare: sostituiscilo con i destinatari reali autorizzati.
- `--landing-style login|awareness` — landing di login realistica (default) o pagina di debrief.
- `--landing FILE` — una tua landing page HTML al posto di quelle integrate.
- `--scenario ID` / `--list-scenarios` — forza un pretesto per tutti / elenca i pretesti.
- `--push` — carica su Gophish **landing page, template e gruppi**. Non crea campagne, non invia.
  Rieseguirlo aggiorna gli oggetti con lo stesso nome.
- `--create-campaign` — oltre al push, **crea la campagna** usando un profilo SMTP che **non consegna**
  (host locale morto, porta 1): Gophish accetta la campagna e **serve la landing page**, i click sono
  tracciati, ma **nessuna e-mail può partire**. L'output stampa il **link della/e landing page**.
- `--phish-url URL` — indirizzo base del phishing server per i link landing (default:
  `http://<host di GOPHISH_URL>`, es. `--phish-url http://<ip-della-VM>`).
- `--capture-passwords` — salva anche la password digitata (opt-in). Senza, si cattura comunque chi ha
  inviato e i campi non-password.
- `--no-capture` — non registra nulla (stile awareness: "Submitted Data" resta vuoto).
- `-o DIR` — esporta anche i file in locale (anteprime `.html`/`.txt`, `landing.html`, gli oggetti
  `.json` e un `README.txt`).

Non vuoi toccare Gophish via rete? Ometti `--push` e usa `-o CARTELLA`: ottieni i file da aprire e
screenshottare, o da importare a mano dalla dashboard (voce *Import*).

---

## 5. Raccogliere gli screenshot (il deliverable)

Dopo `--push`, in Gophish trovi gli oggetti pronti. Da screenshottare per l'ente:

- **Email Templates → `<campagna> - <segmento>`**: oggetto e corpo dell'e-mail mirata (usa l'anteprima
  di Gophish).
- **Landing Pages → `<campagna> - landing`**: la pagina di login.
- **Users & Groups → `<campagna> - <segmento> targets`**: i destinatari segmentati.
- Il form **New Campaign**: selezionando template, landing, gruppo e un (eventuale) sending profile si
  vede la campagna "pronta da lanciare" — **non premere Launch**: la campagna reale non fa parte di
  questo progetto.

Con `--create-campaign` la campagna viene creata davvero (ma con un profilo che non consegna): la
landing page è quindi **servita** e puoi visitarla dal **link stampato in output**
(`http://<phish-url>/?rid=...`), cliccare, vedere il form e i click tracciati — il tutto senza che
parta alcuna e-mail. Imposta `--phish-url` all'indirizzo della VM se il default non è raggiungibile.

Nota: Gophish "fotografa" la landing al momento della creazione della campagna. Se cambi la pagina o le
impostazioni di cattura **dopo**, **ri-esegui `--create-campaign`** (il tool ricrea campagna e oggetti):
una campagna già esistente continua a usare la versione precedente e "Submitted Data" resterebbe vuoto.

Il file `campaign.json` (con `-o`) documenta la campagna (quale template, pagina e gruppo collega):
serve da riferimento scritto, **non viene caricato** da OmomorFinder.

---

## 6. Profilo SMTP e DNS (solo per completezza visiva)

- **Sending profile**: con `--push` OmomorFinder **non** crea profili SMTP e non vede mai credenziali di
  posta. Con `--create-campaign` crea automaticamente un profilo **che non consegna** (host locale morto),
  usato solo perché Gophish richiede un sending profile per una campagna — non invia nulla. Se un giorno
  volessi un invio reale e contenuto (fuori dallo scopo di questo progetto), creeresti a mano un profilo
  verso un mailserver di test come [Mailpit](https://github.com/axllent/mailpit) (`127.0.0.1:1025`).
- **DNS**: perché, in una campagna reale, il link risolva al phishing server, il dominio lookalike
  andrebbe puntato all'IP della VM (resolver di laboratorio o file `hosts` dei bersagli). In questo
  flusso di sola anteprima non è necessario.

---

## 7. Promemoria etico

- Solo destinatari **autorizzati**, in un ambiente di test.
- Lo scopo è **formare e valutare**, non colpire: qui non parte nessuna e-mail e non si raccoglie nulla.
- Informa i responsabili e conserva l'autorizzazione scritta prima di qualsiasi eventuale invio reale,
  che resta **fuori** dallo scopo di OmomorFinder.
