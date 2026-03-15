# 🎯 DayZ Redirect / Fake Server Scanner

> **Narzędzie do wykrywania fałszywych serwerów DayZ, które przekierowują graczy na inne maszyny bez ich wiedzy.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Version](https://img.shields.io/badge/Version-3.0-red)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

---

## 📖 O projekcie

Fałszywe serwery DayZ to specjalnie skonfigurowane instancje, które pojawiają się na liście w przeglądarce serwerów Steam z tysiącami graczy w kolejce (`lqs > 0`), lecz w rzeczywistości **nie hostują żadnej rozgrywki**. Gdy gracz próbuje się połączyć, zostaje cicho przekierowany na zupełnie inny serwer — bez jego wiedzy i zgody.

Skrypt wykrywa te serwery analizując pole `gametype` zwracane przez **Steam Web API** i porównując je z empirycznie odkrytymi sygnaturami. Opcjonalnie odpytuje serwery przez protokół **A2S_RULES (UDP)**, by ustalić rzeczywisty adres docelowy przekierowania.

### Wykrywane sygnatury (2025)

| Klaster | Sygnatura `etm` | Sygnatura `entm` | Mapy |
|---------|-----------------|------------------|------|
| Chernarus / Livonia | `2.000000` | `18.000000` | `chernarusplus`, `chernarus2035`, `enoch` |
| Namalsk | `2.500000` | `9.000000` | `namalsk` |

> Normalne serwery mają różne wartości `etm` (np. `etm12`, `etm4`, `etm6`) i **zawsze** `lqs0`.

---

## ✨ Funkcje

- 🔍 **Analiza Steam API** — skanuje do 20 000 serwerów DayZ bez potrzeby wysyłania pakietów UDP
- 🎯 **Wykrywanie klastrów** — grupuje fałszywe serwery według sygnatur i pokazuje statystyki
- 🌐 **Sondowanie A2S_RULES** — ustala rzeczywisty adres IP/port, na który trafia gracz po przekierowaniu
- ⚡ **Wielowątkowe sondowanie** — równoległa analiza do 20 serwer na raz
- 🖥️ **Tryb pojedynczego IP** — szczegółowa analiza konkretnego serwera (`IP` lub `IP:port`)
- 💾 **Eksport wyników** — zapis do pliku CSV lub JSON
- 🎨 **Kolorowe wyjście terminala** — czytelne raporty dzięki bibliotece `colorama`
- 🔑 **Zarządzanie kluczem API** — zapis klucza w zmiennej środowiskowej lub pliku `.steam_api_key`

---

## 🚀 Szybki start

### Wymagania

- Python **3.10+**
- Klucz Steam Web API → [https://steamcommunity.com/dev/apikey](https://steamcommunity.com/dev/apikey)

### Instalacja

```bash
# Klonowanie repozytorium
git clone https://github.com/twoj-nick/DayzRedirect.git
cd DayzRedirect

# (Opcjonalnie) zainstaluj coloramę dla kolorowego wyjścia
pip install colorama
```

### Uruchamianie

```bash
# Pełne skanowanie (pobiera do 20 000 serwerów)
python dayz_redirect_scanner.py --api-key TWOJ_KLUCZ

# Sprawdzenie konkretnego IP
python dayz_redirect_scanner.py --api-key TWOJ_KLUCZ --ip 123.45.67.89

# Sprawdzenie konkretnego IP:port z A2S_RULES
python dayz_redirect_scanner.py --api-key TWOJ_KLUCZ --ip 123.45.67.89:2302

# Szybsze skanowanie bez sondowania UDP
python dayz_redirect_scanner.py --api-key TWOJ_KLUCZ --no-probe

# Zapis do JSON zamiast CSV
python dayz_redirect_scanner.py --api-key TWOJ_KLUCZ --json wyniki.json
```

---

## 🛠️ Opcje CLI

| Flaga | Skrót | Domyślna wartość | Opis |
|-------|-------|-----------------|------|
| `--api-key` | `-k` | `$STEAM_API_KEY` | Klucz Steam Web API |
| `--output` | `-o` | `dayz_fake_servers.csv` | Plik wyjściowy CSV |
| `--json` | — | *(brak)* | Plik wyjściowy JSON |
| `--max-servers` | `-m` | `20000` | Maks. liczba serwerów do pobrania |
| `--ip` | — | *(brak)* | Tryb: sprawdź konkretny IP lub IP:port |
| `--add-ip` | — | *(brak)* | Dodaj znany redirect IP do listy |
| `--no-probe` | — | `false` | Pomiń sondowanie A2S_RULES (szybciej) |
| `--no-save` | — | `false` | Nie zapisuj wyników do pliku |
| `--show-legit` | — | `false` | Pokaż też legitymne serwery |

---

## 📋 Przykładowe wyjście

```
╔══════════════════════════════════════════════════════╗
║  DayZ Fake Server Scanner v3.0                       ║
║  Mapy: chernarusplus, chernarus2035, enoch, namalsk   ║
║  Bez UDP — czysta analiza Steam API                   ║
╚══════════════════════════════════════════════════════╝

[Steam] Pobieranie listy serwerów (20000 max)...
[Steam] Pobrano 18432 serwerów (4926 fake)

[*] Odpytuję A2S_RULES żeby ustalić adresy redirect...
[A2S] Chernarus/Livonia redirect cluster: próbuję 8 serwerów równolegle...
[A2S] 89.163.212.5:2302 -> 162.19.126.127:2332

============================================================
  WYNIKI SKANOWANIA
============================================================
  Wszystkich serwerów : 18432
  Fake / redirect     : 4926
  Legityne            : 13506
============================================================

┌── CHERNARUS/LIVONIA REDIRECT CLUSTER ──────────────────
│  Serwerów  : 3495  na 42 różnych IP
│  Mapy      : chernarusplus, chernarus2035, enoch
│  Sygnatura : etm=2.000000, entm=18.000000, lqs>0
│  Fake lqs  : 847,230 (łącznie sfałszowanych kolejek)
│  REDIRECT -> 162.19.126.127:2332  (mod: BGZ)
│  Przykłady :
│    89.163.212.5:2302   [DayZ] Public Server #001   [0/60]  lqs=242
│    ...
└──────────────────────────────────────────────────────────
```

---

## 📁 Struktura projektu

```
DayzRedirect/
├── dayz_redirect_scanner.py   # Główny skrypt skanera
├── .steam_api_key             # (opcjonalny) plik z kluczem API — nie commituj!
├── dayz_fake_servers.csv      # (generowany) wyniki skanowania
└── README.md
```

> ⚠️ **Nie commituj pliku `.steam_api_key`** do repozytorium. Dodaj go do `.gitignore`.

---

## ⚙️ Jak to działa

```
┌───────────────────────────────────────────────────────┐
│          Steam Web API (HTTPS)                        │
│  GetServerList → filtr: appid=221100 (DayZ)           │
└───────────────────────┬───────────────────────────────┘
                        │ lista ~20 000 serwerów
                        ▼
┌───────────────────────────────────────────────────────┐
│       Analiza pola `gametype`                         │
│  parse_gametype() → etm, entm, lqs, shard, ...        │
│  match_signature() → porównanie z FAKE_SIGNATURES     │
└───────────────────────┬───────────────────────────────┘
                        │ lista fake serwerów
                        ▼
┌───────────────────────────────────────────────────────┐
│       Sondowanie A2S_RULES (UDP, opcjonalne)          │
│  Challenge-response → odczyt klucz/wartość            │
│  find_redirect_target() → IP:port docelowy            │
└───────────────────────┬───────────────────────────────┘
                        │ raport + eksport CSV/JSON
                        ▼
                   Wyniki w terminalu
```

1. **Pobieranie danych** — skrypt odpytuje Steam Web API i pobiera listę wszystkich dedykowanych serwerów DayZ wraz z metadanymi.
2. **Parsowanie `gametype`** — pole `gametype` zawiera comma-separated tagi takie jak `etm2.500000`, `lqs242`, `entm9.000000`. Funkcja `parse_gametype()` rozkłada je do słownika.
3. **Dopasowanie sygnatur** — każdy serwer jest porównywany z listą `FAKE_SIGNATURES`. Sygnatury zostały odkryte empirycznie na podstawie obserwacji tysięcy serwerów.
4. **Sondowanie A2S_RULES** — dla wykrytych fałszywych serwerów skrypt wysyła pakiet UDP A2S_RULES (protokół Valve), by odczytać klucze konfiguracyjne serwera zawierające IP i port docelowy przekierowania (np. via mod `BGZ`).
5. **Raportowanie** — wyniki są wyświetlane w terminalu i opcjonalnie zapisywane do CSV/JSON.

---

## 🔑 Konfiguracja klucza API

Klucz Steam API możesz przekazać na trzy sposoby (kolejność priorytetów):

1. **Argument CLI**: `--api-key TWOJ_KLUCZ`
2. **Zmienna środowiskowa**: `STEAM_API_KEY=TWOJ_KLUCZ`
3. **Plik `.steam_api_key`** w katalogu skryptu

Przy pierwszym uruchomieniu bez klucza skrypt zapyta o niego interaktywnie i zaproponuje zapis.

---

## 🤝 Wkład w projekt

Pull requesty są mile widziane! Jeśli odkryłeś nową sygnaturę fałszywego serwera, dodaj ją do listy `FAKE_SIGNATURES` w pliku `dayz_redirect_scanner.py`:

```python
FAKE_SIGNATURES = [
    {
        "name":        "Nazwa klastra",
        "etm":         "X.XXXXXX",
        "entm":        "Y.YYYYYY",
        "require_lqs": True,
        "maps":        ["nazwa_mapy"],
    },
    # ...
]
```

---

## ⚠️ Disclaimer

Narzędzie służy **wyłącznie do celów informacyjnych i badawczych**. Autor nie ponosi odpowiedzialności za sposób wykorzystania skryptu. Nie używaj go do ataków na serwery ani niezgodnie z regulaminem Steam.

---

## 📄 Licencja

Projekt jest dostępny na licencji [MIT](LICENSE).

---

<div align="center">
  <sub>Stworzone z ❤️ dla społeczności DayZ · wykrywajmy oszustów razem</sub>
</div>
