# WinHole: odpowiednik Pi-hole jako usługa Windows 10/11

WinHole to lokalny serwer DNS („DNS sinkhole”) działający jako usługa Windows. Zapytania o domeny z list reklam i trackerów dostają odpowiedź `0.0.0.0` / `::`, a wszystkie inne trafiają do zwykłego serwera DNS (upstream). Jest panel w przeglądarce ze statystykami, dziennikiem zapytań i edycją allowlisty/denylisty.

## Co potrafi (wersja 0.1)

| Funkcja | Pi-hole | WinHole |
|---|---|---|
| Blokowanie z list (hosts, zwykłe domeny, `\|\|domena^`) | ✓ | ✓ (domyślnie lista StevenBlack) |
| Automatyczna aktualizacja list („gravity”) | ✓ | ✓ co 24 h + przycisk w panelu, kopia offline na dysku |
| Allowlist / denylist / regex | ✓ | ✓ pliki tekstowe, przeładowywane automatycznie, plus panel |
| Lokalne rekordy DNS | ✓ | ✓ `LocalRecords` w konfiguracji |
| Wyłączenie blokowania na X minut | ✓ | ✓ |
| Statystyki, top domen/klientów, dziennik zapytań | ✓ | ✓ w pamięci (znikają po restarcie usługi) |
| Upstream UDP/TCP | ✓ | ✓ z przełączaniem awaryjnym między serwerami |
| Upstream DNS-over-HTTPS | (przez cloudflared) | ✓ wbudowane, np. `https://1.1.1.1/dns-query` |
| Serwer DNS dla całej sieci LAN | ✓ | ✓ opcjonalnie (`-AllowLan` + `Listen: 0.0.0.0:53`) |
| DHCP | ✓ | ✗ świadomie pominięte |
| Własny cache DNS | ✓ | ✗ korzysta z cache klienta DNS Windows |
| Blokowanie po CNAME (deep CNAME inspection) | ✓ | ✗ jeszcze nie |

## Instalacja

1. Rozpakuj `WinHole-win-x64.zip` do dowolnego folderu.
2. Otwórz **PowerShell jako administrator** w tym folderze.
3. Uruchom:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -SetSystemDns
   ```

   Skrypt kopiuje pliki do `C:\Program Files\WinHole`, rejestruje usługę `WinHole` (start automatyczny, restart po awarii), uruchamia ją, sprawdza, czy odpowiada na `127.0.0.1:53`, i dopiero wtedy ustawia DNS wszystkich aktywnych kart sieciowych na `127.0.0.1` i `::1`. Poprzednie ustawienia zapisuje w `C:\ProgramData\WinHole\dns-backup.json`.

   Bez `-SetSystemDns` usługa działa, ale Windows jej nie używa, dopóki sam nie ustawisz DNS.

4. Otwórz panel: <http://127.0.0.1:8053>
5. **Wyłącz „Bezpieczny DNS” (DNS-over-HTTPS) w przeglądarkach** (Chrome/Edge: Ustawienia → Prywatność → Użyj bezpiecznego DNS; Firefox: Ustawienia → DNS przez HTTPS). Inaczej przeglądarka omija WinHole.

Test w PowerShell:

```powershell
Resolve-DnsName doubleclick.net   # powinno zwrócić 0.0.0.0
Resolve-DnsName example.com       # normalny adres
```

### Gdy coś pójdzie nie tak

Jeśli usługa nie działa, a DNS wskazuje na `127.0.0.1`, internet „przestaje działać”. Przywróć DNS:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\WinHole\restore-dns.ps1"
```

Logi: Podgląd zdarzeń → Dzienniki systemu Windows → Aplikacja (źródło `WinHole`).

Najczęstszy problem: port 53 zajęty przez Udostępnianie połączenia internetowego (usługa `SharedAccess`), NAT Hyper-V/WSL albo Docker. Instalator ostrzega, jeśli port jest zajęty.

### Odinstalowanie

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\WinHole\uninstall.ps1"            # zostawia listy
powershell -ExecutionPolicy Bypass -File "C:\Program Files\WinHole\uninstall.ps1" -RemoveData
```

## Konfiguracja

Plik `C:\Program Files\WinHole\appsettings.json`, sekcja `WinHole`. Po zmianie: `Restart-Service WinHole`. Aktualizacja przez `install.ps1` nie nadpisuje tego pliku (chyba że podasz `-OverwriteConfig`).

| Klucz | Domyślnie | Opis |
|---|---|---|
| `Listen` | `127.0.0.1:53`, `[::1]:53` | Adresy nasłuchu (UDP i TCP). Dla całej sieci: `0.0.0.0:53` |
| `Upstreams` | `1.1.1.1`, `9.9.9.9` | Serwery docelowe: `IP`, `IP:port`, `[IPv6]:port` lub `https://…` (DoH) |
| `Blocklists` | StevenBlack hosts | Adresy URL lub ścieżki do plików z listami |
| `BlocklistRefreshHours` | `24` | Co ile godzin pobierać listy |
| `BlockSubdomains` | `true` | Blokuj też subdomeny domen z list (`x.ads.com` gdy na liście jest `ads.com`) |
| `BlockingMode` | `NullIp` | `NullIp` (0.0.0.0 / ::, jak Pi-hole) albo `NxDomain` |
| `LocalRecords` | `winhole.lan → 127.0.0.1` | Własne nazwy, np. `"nas.lan": "192.168.1.10"` |
| `DataDirectory` | `C:\ProgramData\WinHole` | Listy, allowlist, kopie pobranych list |
| `WebUrls` | `http://127.0.0.1:8053` | Adres panelu |
| `ApiToken` | pusty | Wymagany token (nagłówek `X-Api-Token`), ustaw go, jeśli wystawiasz panel w LAN |
| `QueryLogSize` | `5000` | Ile ostatnich zapytań trzymać w dzienniku |

Do DoH używaj adresów z IP w nazwie (`https://1.1.1.1/dns-query`, `https://9.9.9.9/dns-query`), żeby usługa nie musiała rozwiązywać nazwy serwera DoH sama przez siebie.

Pliki list w `C:\ProgramData\WinHole` (jedna pozycja na linię, `#` to komentarz, zmiany działają po ok. pół sekundy):

- `allowlist.txt`: nigdy nie blokuj (razem z subdomenami),
- `denylist.txt`: zawsze blokuj (razem z subdomenami),
- `regex-denylist.txt`: wyrażenia regularne .NET dopasowywane do pełnej nazwy.

### Cała sieć domowa przez WinHole

1. W `appsettings.json` ustaw `"Listen": [ "0.0.0.0:53", "[::]:53" ]` oraz `"WebUrls": "http://0.0.0.0:8053"`, `"ApiToken": "jakieś-hasło"` i dopisz IP komputera do `AllowedHosts`.
2. `install.ps1 -AllowLan` otwiera port 53 w zaporze (profil Prywatny).
3. Na routerze ustaw DNS w DHCP na stały adres IP tego komputera. Komputer musi wtedy być włączony, żeby sieć miała DNS.

## API

Wszystkie zmiany wymagają nagłówka `X-WinHole: 1` (ochrona przed stronami WWW wywołującymi API w tle).

- `GET /api/summary`: stan, liczniki, top domen, wykres 24 h
- `GET /api/queries?limit=100&status=Blocked&search=google`
- `GET /api/check/{domena}`: czy i dlaczego domena jest blokowana
- `GET|POST|DELETE /api/lists/{allow|deny|regex}` (POST: `{"entry":"domena"}`, DELETE: `?entry=domena`)
- `POST /api/gravity/update`, `POST /api/disable?minutes=5`, `POST /api/enable`

## Budowanie ze źródeł

Wymaga .NET 8 SDK.

```powershell
dotnet test
dotnet publish src/WinHole -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish
copy scripts\*.ps1 publish\
```

Uruchomienie testowe bez instalacji jako usługi (na innym porcie, bez praw administratora):

```powershell
.\WinHole.exe --WinHole:Listen:0=127.0.0.1:5353 --WinHole:Listen:1=[::1]:5353
nslookup -port=5353 doubleclick.net 127.0.0.1
```
