# Guida a Gophish con OmomorFinder

> ⚠️ **Solo uso didattico e autorizzato.** Una campagna di phishing simulata va fatta **solo** su
> destinatari che hanno acconsentito (i tuoi colleghi/compagni nell'ambito di un test interno) e in
> un ambiente di laboratorio. Non usare mai questi strumenti su persone o aziende terze.

Questa guida spiega cos'è [Gophish](https://getgophish.com/), come configurarlo e come farlo
pilotare da OmomorFinder per un test di *security awareness*. OmomorFinder trova i domini lookalike e
genera i contenuti; **Gophish** è il framework che gestisce campagna, invio e raccolta dei risultati.

---

## 1. Cos'è Gophish

Gophish è un server unico con due "facce":

| Componente | Porta di default | A cosa serve |
|------------|------------------|--------------|
| **Admin server** | `https://127.0.0.1:3333` (certificato self-signed) | la dashboard e le **API** che OmomorFinder usa |
| **Phishing server** | `http://0.0.0.0:80` | serve le **landing page** ai destinatari e traccia click/apertura |

Tu hai l'admin su **porta 3333**: è lì che punta OmomorFinder.

I "mattoni" di una campagna in Gophish sono cinque:

1. **Sending Profile** (profilo SMTP) — il server di posta da cui partono le e-mail.
2. **Email Template** — oggetto e corpo del messaggio (con variabili come `{{.FirstName}}`, `{{.URL}}`).
3. **Landing Page** — la pagina che si apre cliccando il link.
4. **Users & Groups** — i destinatari, raggruppati.
5. **Campaign** — mette insieme i quattro elementi sopra e **avvia l'invio**.

OmomorFinder crea per te i punti 2, 3 e 4 (e, se glielo chiedi, il punto 5). Il **profilo SMTP (1)**
lo crei tu in Gophish: contiene credenziali di posta e OmomorFinder, per scelta, non le gestisce.

---

## 2. Avvio e API key

1. Avvia Gophish su Kali (lo hai già fatto, gira su `:3333`). Al primo avvio stampa in console la
   **password temporanea dell'utente `admin`**: serve per entrare nella dashboard.
2. Apri `https://127.0.0.1:3333` nel browser di Kali, accetta il certificato self-signed, accedi e
   cambia la password.
3. Vai su **Account Settings** (in alto a destra): lì trovi la **API Key**. Copiala.

---

## 3. Dire a OmomorFinder dove trovare Gophish

OmomorFinder legge due variabili d'ambiente (anche da un file `.env` nella cartella corrente o in
`~/.config/omomorfinder/.env`):

```bash
export GOPHISH_URL="https://localhost:3333"      # opzionale, è già il default
export GOPHISH_API_KEY="la-tua-api-key"
```

Verifica subito la connessione (il certificato self-signed è accettato di default):

```bash
omomorfinder campaign --check
```

Dovresti vedere `● Gophish reachable at …` e l'elenco dei profili SMTP. Se compare
`▲ no sending profile yet`, passa al punto 4.

---

## 4. Creare un profilo SMTP (per inviare davvero)

L'invio richiede un **Sending Profile**. In un laboratorio hai due strade:

- **Mailserver di test** (consigliato): uno strumento come [MailHog](https://github.com/mailhog/MailHog)
  o `smtp4dev` cattura le e-mail senza spedirle a Internet. In Gophish → **Sending Profiles** →
  *New Profile*: `Host: 127.0.0.1:1025`, nessuna autenticazione, `From: it-support@<dominio-lookalike>`.
- **SMTP reale** del laboratorio, se autorizzato.

Dai al profilo un nome (es. `Lab SMTP`): è il nome che passerai a OmomorFinder con `--smtp-name`.
OmomorFinder non crea questo profilo e non vede mai le credenziali: le inserisci solo nella UI di Gophish.

---

## 5. Il flusso completo con OmomorFinder

```bash
# 1) Scansione del dominio aziendale: salva i risultati (serve il JSON)
omomorfinder esempio.com -o risultati

# 2) Genera la campagna dai lookalike trovati e caricala su Gophish (NON invia)
omomorfinder campaign -r persone.csv --from-scan risultati/esempio.com-*.json --push

# 3) Quando sei pronto, lancia l'invio (richiede il profilo SMTP e conferma)
omomorfinder campaign -r persone.csv --from-scan risultati/esempio.com-*.json \
             --push --launch --smtp-name "Lab SMTP" --landing-url http://<ip-kali>
```

Cosa fa ogni opzione:

- `--from-scan FILE` — riusa i domini lookalike della scansione come mittente e host dei link.
- `--push` — carica su Gophish la landing page, i template e i gruppi (una e-mail per segmento di
  reparto). **Non invia nulla.** Rieseguirlo aggiorna gli oggetti con lo stesso nome.
- `--launch` — crea la **campagna** in Gophish, che fa partire le e-mail. Chiede conferma (saltala
  con `-y` solo se sai cosa stai facendo); senza un terminale interattivo e senza `-y` non invia.
- `--smtp-name NOME` — il profilo SMTP da usare (obbligatorio per `--launch`).
- `--landing-url URL` — l'indirizzo del **phishing server** che i destinatari raggiungono: di solito
  `http://<ip-di-kali>` (o il dominio lookalike se lo fai puntare a Kali). Senza, usa
  `http://<dominio-lookalike>` per segmento.

Non vuoi toccare Gophish via rete? Ometti `--push` e usa `-o CARTELLA`: ottieni i file JSON da
importare a mano dalla dashboard (voce *Import*).

---

## 6. Landing page e DNS

Il link nell'e-mail deve risolvere al **phishing server** di Gophish. In laboratorio:

- modo semplice: `--landing-url http://<ip-di-kali>` — il link usa direttamente l'IP di Kali;
- modo realistico: fai puntare il **dominio lookalike** all'IP di Kali (record DNS nel tuo resolver
  di laboratorio o nel file `hosts` delle macchine bersaglio) e lascia che OmomorFinder usi il dominio.

La landing predefinita che OmomorFinder genera è una **pagina educativa** ("questo era un test") che
**non chiede e non salva password** (`capture_passwords: false`). Puoi sostituirla con una tua con
`--landing FILE`.

---

## 7. Vedere i risultati

Durante e dopo la campagna, nella dashboard di Gophish (**Campaigns → la tua campagna**) vedi la
timeline: e-mail inviate, aperte, link cliccati, dati inviati. È il materiale con cui poi fai la
formazione: chi ha cliccato, su quale pretesto, e quali segnali non ha riconosciuto (OmomorFinder li
elenca già per ogni e-mail nel suo output a terminale).

---

## 8. Promemoria etico

- Solo destinatari **autorizzati**, in un ambiente di test.
- Lo scopo è **formare**, non colpire: la landing educa, non raccoglie password.
- Conserva l'autorizzazione scritta del test e informa i responsabili prima di lanciare.
