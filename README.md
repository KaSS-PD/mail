# KaSS Mail pre Claude

WordPress plugin, ktorý z kasspd.sk urobí **vlastný konektor (MCP server) pre Claude**.
Claude cez neho vidí tvoje Gmail účty v doméne kasspd.sk (napr. podujatia@, propagacia@):
vie hľadať, čítať vlákna, pripravovať koncepty a pracovať s kalendárom (čítať udalosti, pridávať nové). **Nič neodosiela a neposiela pozvánky.**

Tvoj bežný Gmail konektor v Claude zostáva pripojený na tomas@arspreuge.sk – oba fungujú naraz.

---

## 1. Google Cloud projekt (jednorazovo, ~10 min)

Prihlás sa ako admin Google Workspace KaSS na <https://console.cloud.google.com>.

1. **Nový projekt** – napr. `kass-mail-claude`.
2. **APIs & Services → Library** → zapni **Gmail API** a **Google Calendar API** (*Enable*).
3. **Google Auth Platform → Branding / OAuth consent screen**
   - App name: `KaSS Mail pre Claude`, support e-mail: tvoj kasspd.sk
   - **Audience: Internal** ← dôležité: žiadne overovanie u Googlu, žiadne vypršanie po 7 dňoch, prihlásiť sa dajú len kasspd.sk účty.
4. **Data access → Add scopes**: `gmail.readonly`, `gmail.compose`, `calendar.calendarlist.readonly`, `calendar.events`.
5. **Clients → Create client** → typ **Web application**
   - **Authorized redirect URI**: `https://kasspd.sk/kmm-oauth/google-callback`
     (presnú adresu ukazuje plugin v nastaveniach)
   - Ulož si **Client ID** a **Client Secret**.

> Ak v admin.google.com → Bezpečnosť → Prístup k API máš blokované neschválené aplikácie,
> pridaj tento Client ID medzi dôveryhodné.

## 2. WordPress

1. Nahraj plugin (Pluginy → Pridať nový → Nahrať plugin → `kass-mail-mcp.zip`) a aktivuj.
2. Do `wp-config.php` pridaj (pred „That's all, stop editing“) vlastný šifrovací kľúč –
   plugin ti náhodný vygeneruje a ukáže v menu **Moje maily**:
   ```php
   define( 'KMM_ENCRYPTION_KEY', 'sem-dlhy-nahodny-retazec' );
   ```
3. Menu **Moje maily** → časť *Nastavenia*: vlož Client ID, Client Secret, domény `kasspd.sk`, ulož.
4. **+ Pripojiť Gmail účet** → prihlás sa napr. podujatia@kasspd.sk. Pre ďalší účet zopakuj.

Požiadavky: PHP 8.1+, zapnuté „pekné“ trvalé odkazy (permalinks), HTTPS.

## 3. Claude

1. Claude → **Nastavenia → Konektory → Pridať vlastný konektor**
2. Názov: `KaSS Mail`, URL: `https://kasspd.sk/wp-json/kass-mail/v1/mcp`
3. **Pripojiť** → otvorí sa prihlásenie do WordPressu → **Povoliť**.
4. V rozhovore zapni konektor KaSS Mail (ikonka nástrojov) a pýtaj sa, napr.
   *„Čo nové prišlo na podujatia@ za posledný týždeň?“*

> Ak je Claude účet v organizácii (Team/Enterprise), vlastný konektor môže najprv musieť pridať vlastník organizácie.

---

## Bezpečnosť

- Prístup majú len administrátori webu a loginy uvedené v nastaveniach; každý vidí iba **svoje** pripojené účty.
- Google tokeny sú v databáze šifrované (libsodium), tokeny pre Claude sa ukladajú len ako hash.
- Prihlásenie Claude používa OAuth 2.1 s PKCE; návratové adresy sú obmedzené na claude.ai / claude.com.
- Prístup Claude zrušíš v **Moje maily → Odvolať všetky pripojenia Claude**, prístup ku Gmailu tlačidlom **Odpojiť**.

## Riešenie problémov

| Problém | Riešenie |
|---|---|
| Claude hlási chybu pri pripájaní | Skontroluj, že `https://kasspd.sk/.well-known/oauth-authorization-server` vracia JSON. Niektoré bezpečnostné pluginy blokujú REST API alebo `/.well-known/` – povoľ ich. |
| Stále „Unauthorized“ | Hosting zahadzuje hlavičku Authorization. Do `.htaccess` pridaj: `SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1` |
| „Google nevrátil obnovovací token“ | Na myaccount.google.com/permissions odober aplikáciu a pripoj účet znova. |
| Konflikt s JWT pluginom | Pluginy, ktoré spracúvajú `Bearer` tokeny pre celé REST API, môžu požiadavku zamietnuť skôr – vynechaj pre ne cestu `/kass-mail/v1/mcp`. |

## Nástroje pre Claude

| Nástroj | Čo robí |
|---|---|
| `list_accounts` | zoznam pripojených účtov a ich stav |
| `search_mail` | hľadanie (Gmail syntax), voliteľne v jednom účte |
| `read_thread` | celé vlákno – text správ, zoznam príloh |
| `create_draft` | koncept novej správy alebo odpovede vo vlákne (neodosiela) |
| `list_calendars` | kalendáre účtu (vlastné aj zdieľané) |
| `list_events` | udalosti v období (predvolene dnes + 14 dní) |
| `create_event` | nová udalosť (celodenná alebo s časom), bez pozvánok |

Po aktualizácii na verziu 1.1.0 (kalendár) treba účet v **Moje maily** pripojiť znova – Google musí povoliť nový prístup.
