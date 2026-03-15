#!/usr/bin/env python3
"""
DayZ Redirect / Fake Server Scanner v3.0
==========================================
Wykrywa fake serwery DayZ przez analize sygnatur w polu 'gametype' Steam API.

Sygnatura fake serwera (odkryta empirycznie):
  - etm2.500000,entm9.000000  <- identyczne u wszystkich fake serwerow
  - lqs > 0                   <- sztuczna kolejka (normalne maja lqs0)
  - players = 0               <- 0 graczy mimo duzego lqs

Normalne serwery maja rozne etm (etm12, etm4, etm6...) i zawsze lqs0.
"""

import json, os, sys, time, argparse, datetime, collections, urllib.request, urllib.parse, re, socket, struct
from dataclasses import dataclass, field, asdict
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

# ─────────────────────────────────────────────
#  Kolory terminala
# ─────────────────────────────────────────────
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    RED=Fore.RED+Style.BRIGHT; GREEN=Fore.GREEN+Style.BRIGHT; YELLOW=Fore.YELLOW+Style.BRIGHT
    CYAN=Fore.CYAN+Style.BRIGHT; MAGENTA=Fore.MAGENTA+Style.BRIGHT; WHITE=Fore.WHITE+Style.BRIGHT
    DIM=Style.DIM; RESET=Style.RESET_ALL
except ImportError:
    RED=GREEN=YELLOW=CYAN=MAGENTA=WHITE=DIM=RESET=""

# ─────────────────────────────────────────────
#  Konfiguracja
# ─────────────────────────────────────────────
DAYZ_APP_ID   = 221100
STEAM_API_URL = "https://api.steampowered.com/IGameServersService/GetServerList/v1/"

KNOWN_REDIRECT_IPS = {"162.19.126.127"}

# Sygnatury fake serwerow odkryte empirycznie z danych Steam API
# Format: lista wartosci ktore MUSZA byc obecne w polu gametype
FAKE_SIGNATURES = [
    # Odkryte empirycznie z danych Steam API (2025)
    # Chernarus, Chernarus 2035, Livonia (enoch) — 3495/3506 serwerów z lqs>0
    {
        "name":        "Chernarus/Livonia redirect cluster",
        "etm":         "2.000000",
        "entm":        "18.000000",
        "require_lqs": True,
        "maps":        ["chernarusplus", "chernarus2035", "enoch"],
    },
    # Namalsk — 1431/1432 serwerów z lqs>0
    {
        "name":        "Namalsk redirect cluster",
        "etm":         "2.500000",
        "entm":        "9.000000",
        "require_lqs": True,
        "maps":        ["namalsk"],
    },
]

# ─────────────────────────────────────────────
#  Parsowanie pola gametype
# ─────────────────────────────────────────────
def parse_gametype(gt: str) -> dict:
    """
    Rozklada pole gametype na slownik.
    Przyklad: "battleye,external,privHive,shard123ABC,lqs242,etm2.500000,entm9.000000,mod,15:52"
    -> {
         'battleye': True, 'external': True, 'privHive': True,
         'shard': '123ABC', 'lqs': 242, 'etm': 2.5, 'entm': 9.0,
         'mod': True, 'time': '15:52'
       }
    """
    result = {}
    for part in gt.split(","):
        part = part.strip()
        if not part:
            continue
        # lqsNUM
        m = re.match(r'^lqs(\d+)$', part)
        if m:
            result['lqs'] = int(m.group(1))
            continue
        # etmNUM
        m = re.match(r'^etm([\d.]+)$', part)
        if m:
            result['etm'] = m.group(1)
            continue
        # entmNUM
        m = re.match(r'^entm([\d.]+)$', part)
        if m:
            result['entm'] = m.group(1)
            continue
        # shardXXX
        m = re.match(r'^shard(.+)$', part)
        if m:
            result['shard'] = m.group(1)
            continue
        # time HH:MM
        m = re.match(r'^\d{2}:\d{2}$', part)
        if m:
            result['time'] = part
            continue
        # flagi boolean
        result[part] = True
    return result


def match_signature(parsed: dict, sig: dict) -> bool:
    """Sprawdza czy sparsowany gametype pasuje do sygnatury fake serwera."""
    if sig.get("etm") and parsed.get("etm") != sig["etm"]:
        return False
    if sig.get("entm") and parsed.get("entm") != sig["entm"]:
        return False
    if sig.get("require_lqs") and parsed.get("lqs", 0) == 0:
        return False
    return True


# ─────────────────────────────────────────────
#  Struktury danych
# ─────────────────────────────────────────────
@dataclass
class Server:
    ip: str
    port: int
    name: str        = ""
    players: int     = 0
    max_players: int = 0
    map_name: str    = ""
    gametype: str    = ""
    steamid: str     = ""
    is_fake: bool       = False
    fake_signature: str = ""
    lqs: int            = 0
    etm: str            = ""
    entm: str           = ""
    # Adres docelowy redirect (z A2S_RULES)
    redirect_target: str = ""   # np. "162.19.126.127:2332"
    redirect_mod: str    = ""   # np. "BGZ"

# ─────────────────────────────────────────────
#  A2S_RULES — wykrywanie adresu docelowego
# ─────────────────────────────────────────────
# Znane mody powodujące redirect i ich nazwy w rules
REDIRECT_MOD_NAMES = {"BGZ", "bgz", "Bgz", "skyfall", "Skyfall", "manhunt", "Manhunt"}

# Regex do wyłapania IP:port gdziekolwiek w wartości rules
IP_PORT_RE = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})[:\s](\d{2,5})')
IP_ONLY_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')


def a2s_rules(ip: str, port: int, timeout: float = 2.5) -> dict:
    """
    Odpytuje serwer o A2S_RULES. Zwraca slownik key->value lub pusty dict.

    UWAGA: Fake serwery DayZ pakują liste modów jako binary blob w kluczu
    który po UTF-8 decode wychodzi pusty lub jako śmieci. Używamy latin-1
    żeby zachować wszystkie bajty, i zachowujemy WSZYSTKIE wpisy (też puste klucze)
    pod syntetycznym kluczem "_binary_N".
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(b'\xff\xff\xff\xff\x56\xff\xff\xff\xff', (ip, port))
        data = sock.recv(4096)

        if len(data) >= 9 and data[4] == 0x41:
            challenge = data[5:9]
            sock.sendto(b'\xff\xff\xff\xff\x56' + challenge, (ip, port))
            data = sock.recv(8192)

        if len(data) < 7 or data[4] != 0x45:
            return {}

        pos = 5
        count = struct.unpack_from('<H', data, pos)[0]
        pos += 2
        rules = {}
        binary_idx = 0
        for _ in range(count):
            end = data.index(b'\x00', pos)
            # latin-1 zachowuje wszystkie bajty 0x00-0xFF bez błędów
            key_raw = data[pos:end]
            key     = key_raw.decode('latin-1').strip()
            pos     = end + 1
            end     = data.index(b'\x00', pos)
            val_raw = data[pos:end]
            val     = val_raw.decode('latin-1').strip()
            pos     = end + 1

            if key:
                rules[key] = val
            else:
                # Pusty klucz = binary blob z listą modów
                rules[f"_binary_{binary_idx}"] = val
                binary_idx += 1

        return rules
    except Exception:
        return {}
    finally:
        sock.close()


def find_redirect_target(rules: dict) -> tuple[str, str]:
    """
    Przeszukuje A2S_RULES w poszukiwaniu adresu redirect i nazwy modu.
    Zwraca (redirect_target, redirect_mod) lub ("", "").

    Uwaga: w fake serwerach DayZ lista modow jest spakowana w wartosci
    pustego klucza jako jeden string z separatorami (\\n, spacje).
    BGZ pojawia sie w tej wartosci, nie jako osobny klucz.
    """
    redirect_target = ""
    redirect_mod    = ""

    # Zlacz wszystkie wartosci rules do jednego stringa do przeszukiwania
    all_values = "\n".join(rules.values())
    all_text   = all_values + "\n" + "\n".join(rules.keys())

    # 1. Szukaj znanych nazw modow redirect WSZDZIE (klucze i wartosci)
    for mod_name in REDIRECT_MOD_NAMES:
        if mod_name in all_text:
            redirect_mod = mod_name
            break

    # 2. Szukaj IP:port wszdzie w wartosciach
    m = IP_PORT_RE.search(all_values)
    if m:
        ip_str   = m.group(1)
        port_str = m.group(2)
        if not ip_str.startswith(('10.', '192.168.', '172.', '127.')):
            redirect_target = f"{ip_str}:{port_str}"

    # 3. Szukaj po kluczach sugerujacych redirect
    if not redirect_target:
        for key, val in rules.items():
            if any(rk in key.lower() for rk in ['redirect', 'forward', 'target', 'connect']):
                m = IP_PORT_RE.search(val) or IP_ONLY_RE.search(val)
                if m:
                    redirect_target = m.group(0)
                    redirect_mod    = redirect_mod or key
                    break

    return redirect_target, redirect_mod


def probe_redirect_targets(fake_servers: list, max_probes: int = 50,
                           timeout: float = 2.0) -> dict[str, tuple[str, str]]:
    """
    Odpytuje A2S_RULES równolegle na wielu fake serwerach z każdego klastra.
    Próbuje max_probes serwerów na klaster, równolegle po 20 naraz.
    """
    by_sig: dict[str, list] = collections.defaultdict(list)
    for s in fake_servers:
        by_sig[s.fake_signature].append(s)

    results: dict[str, tuple[str, str]] = {}

    for sig, servers in by_sig.items():
        candidates = servers[:max_probes]
        print(f"{DIM}[A2S] {sig}: próbuję {len(candidates)} serwerów równolegle...{RESET}")

        found = ("", "")

        def probe_one(srv):
            rules = a2s_rules(srv.ip, srv.port, timeout)
            if not rules:
                return None
            target, mod = find_redirect_target(rules)
            # Jesli znaleziono mod redirect (nawet bez IP) — zwroc
            if target or mod:
                return (target, mod, srv.ip, srv.port, rules)
            return ("", "", srv.ip, srv.port, rules) if rules else None

        with ThreadPoolExecutor(max_workers=20) as ex:
            futures = {ex.submit(probe_one, srv): srv for srv in candidates}
            for future in futures:
                try:
                    result = future.result()
                    if result is None:
                        continue
                    target, mod, srv_ip, srv_port, rules = result
                    if target or mod:
                        found = (target or "przez mod", mod)
                        label = f"{target}" if target else f"redirect przez mod {mod}"
                        print(f"{DIM}[A2S] {srv_ip}:{srv_port} -> {label}{RESET}")
                        for f in futures:
                            f.cancel()
                        break
                    elif rules and not found[0]:
                        print(f"{DIM}[A2S] {srv_ip}:{srv_port} odpowiedział, brak redirect w rules{RESET}")
                        for k, v in list(rules.items())[:5]:
                            print(f"{DIM}       {k} = {v[:80]}{RESET}")
                except Exception:
                    pass

        if found[0]:
            results[sig] = found
        else:
            print(f"{YELLOW}[A2S] {sig}: brak odpowiedzi na {len(candidates)} próbach{RESET}")

    return results


# ─────────────────────────────────────────────
#  Steam Web API
# ─────────────────────────────────────────────
def fetch_steam(api_key: str, max_servers: int = 20000,
                filter_ip: str = "") -> list[Server]:
    """
    Pobiera liste serwerow DayZ ze Steam Web API.
    Opcjonalnie filtruje po IP (gameaddr).
    """
    base_filter = f"\\appid\\{DAYZ_APP_ID}\\dedicated\\1"
    if filter_ip:
        base_filter += f"\\gameaddr\\{filter_ip}"

    params = urllib.parse.urlencode({
        "filter": base_filter,
        "limit":  min(max_servers, 20000),
        "key":    api_key,
    })
    url = f"{STEAM_API_URL}?{params}"

    if filter_ip:
        print(f"{CYAN}[Steam] Pobieranie serwerow dla IP {filter_ip}...{RESET}")
    else:
        print(f"{CYAN}[Steam] Pobieranie listy serwerow ({max_servers} max)...{RESET}")

    req = urllib.request.Request(url, headers={"User-Agent": "DayZFakeScanner/3.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200:
            raise Exception(f"HTTP {resp.status}")
        data = json.loads(resp.read().decode())

    raw = data.get("response", {}).get("servers", [])
    out = []
    for s in raw:
        addr = s.get("addr", "")
        if ":" not in addr:
            continue
        ip, port_str = addr.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            continue

        gt     = s.get("gametype", "")
        parsed = parse_gametype(gt)

        srv = Server(
            ip          = ip,
            port        = port,
            name        = s.get("name", ""),
            players     = s.get("players", 0),
            max_players = s.get("max_players", 0),
            map_name    = s.get("map", ""),
            gametype    = gt,
            steamid     = s.get("steamid", ""),
            lqs         = parsed.get("lqs", 0),
            etm         = parsed.get("etm", ""),
            entm        = parsed.get("entm", ""),
        )

        # Sprawdz sygnatury
        for sig in FAKE_SIGNATURES:
            if match_signature(parsed, sig):
                srv.is_fake       = True
                srv.fake_signature = sig["name"]
                break

        # Sprawdz znane redirect IP
        if ip in KNOWN_REDIRECT_IPS:
            srv.is_fake        = True
            srv.fake_signature = "znany redirect IP"

        out.append(srv)

    total_fake = sum(1 for s in out if s.is_fake)
    print(f"{GREEN}[Steam] Pobrano {len(out)} serwerow "
          f"({RED}{total_fake} fake{GREEN}){RESET}")
    return out


# ─────────────────────────────────────────────
#  Output
# ─────────────────────────────────────────────
def print_results(servers: list[Server], redirect_targets: dict = {}):
    fake    = [s for s in servers if s.is_fake]
    legit   = [s for s in servers if not s.is_fake]

    by_sig: dict[str, list[Server]] = collections.defaultdict(list)
    for s in fake:
        by_sig[s.fake_signature].append(s)

    print(f"\n{'=' * 60}")
    print(f"{WHITE}  WYNIKI SKANOWANIA{RESET}")
    print(f"{'=' * 60}")
    print(f"  Wszystkich serwerow : {CYAN}{len(servers)}{RESET}")
    print(f"  Fake / redirect     : {RED}{len(fake)}{RESET}")
    print(f"  Legitne          : {GREEN}{len(legit)}{RESET}")
    print(f"{'=' * 60}\n")

    for sig_name, group in sorted(by_sig.items(), key=lambda x: -len(x[1])):
        unique_ips  = {s.ip for s in group}
        total_lqs   = sum(s.lqs for s in group)
        sample_etm  = group[0].etm  if group else ""
        sample_entm = group[0].entm if group else ""

        # Pobierz redirect target dla tego klastra
        r_target, r_mod = redirect_targets.get(sig_name, ("", ""))

        # Znajdz mapy z definicji sygnatury
        sig_def  = next((s for s in FAKE_SIGNATURES if s["name"] == sig_name), {})
        sig_maps = ", ".join(sig_def.get("maps", []))

        print(f"{RED}┌── {sig_name.upper()} ──────────────────────────────{RESET}")
        print(f"{RED}│{RESET}  Serwerow  : {RED}{len(group)}{RESET}  na {len(unique_ips)} roznych IP")
        if sig_maps:
            print(f"{RED}│{RESET}  Mapy     : {CYAN}{sig_maps}{RESET}")
        print(f"{RED}│{RESET}  Sygnatura : etm={YELLOW}{sample_etm}{RESET}, entm={YELLOW}{sample_entm}{RESET}, lqs>0")
        print(f"{RED}│{RESET}  Fake lqs  : {RED}{total_lqs:,}{RESET} (lacznie sfalszowanych kolejek)")

        if r_target:
            print(f"{RED}│{RESET}  {RED}REDIRECT -> {MAGENTA}{r_target}{RESET}"
                  + (f"  {DIM}(mod: {r_mod}){RESET}" if r_mod else ""))
        else:
            print(f"{RED}│{RESET}  Redirect  : {YELLOW}nieznany (A2S timeout){RESET}")

        print(f"{RED}│{RESET}  Przykłady :")
        for s in group[:5]:
            lqs_str = f"{MAGENTA}lqs={s.lqs}{RESET}"
            print(f"{RED}│{RESET}    {CYAN}{s.ip}:{s.port}{RESET}  "
                  f"{DIM}{s.name[:45]}{RESET}  "
                  f"[{s.players}/{s.max_players}]  {lqs_str}")
        if len(group) > 5:
            print(f"{RED}│{RESET}    ... i {len(group) - 5} wiecej")
        print(f"{RED}└{'─' * 50}{RESET}\n")

    if not fake:
        print(f"{GREEN}  Nie wykryto fake serwerow.{RESET}\n")


def print_server_detail(s: Server):
    """Szczegolowy widok jednego serwera."""
    status = f"{RED}⚠ FAKE / REDIRECT{RESET}" if s.is_fake else f"{GREEN}✓ LEGITYMNY{RESET}"
    print(f"\n{'=' * 55}")
    print(f"  {s.ip}:{s.port}")
    print(f"{'=' * 55}")
    print(f"  Status    : {status}")
    if s.is_fake:
        print(f"  Sygnatura : {YELLOW}{s.fake_signature}{RESET}")
    print(f"  Nazwa     : {s.name}")
    print(f"  Mapa      : {s.map_name}")
    print(f"  Gracze    : {s.players}/{s.max_players}")
    print(f"  Kolejka   : {RED if s.lqs > 0 else DIM}lqs={s.lqs}{RESET}")
    print(f"  etm/entm  : {s.etm} / {s.entm}")
    print(f"  Gametype  : {DIM}{s.gametype[:100]}{RESET}")
    print(f"  SteamID   : {s.steamid}")
    print()


def save_csv(servers: list[Server], path: str):
    fake = [s for s in servers if s.is_fake]
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# DayZ Fake Server Scanner v3.0 - {datetime.datetime.now()}\n")
        f.write("ip,port,name,players,max_players,map,lqs,etm,entm,fake_signature,steamid,gametype\n")
        for s in fake:
            esc = lambda x: str(x).replace('"', '""')
            f.write(f'"{esc(s.ip)}",{s.port},"{esc(s.name)}",'
                    f'{s.players},{s.max_players},"{esc(s.map_name)}",'
                    f'{s.lqs},"{s.etm}","{s.entm}",'
                    f'"{esc(s.fake_signature)}","{s.steamid}","{esc(s.gametype)}"\n')
    print(f"{GREEN}[+] CSV zapisany: {path} ({len(fake)} fake serwerow){RESET}")


def save_json(servers: list[Server], path: str):
    fake = [s for s in servers if s.is_fake]
    data = {
        "scan_date":    datetime.datetime.now().isoformat(),
        "signatures":   [s["name"] for s in FAKE_SIGNATURES],
        "known_ips":    list(KNOWN_REDIRECT_IPS),
        "stats": {
            "total":    len(servers),
            "fake":     len(fake),
            "legit":    len(servers) - len(fake),
        },
        "fake_servers": [asdict(s) for s in fake],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"{GREEN}[+] JSON zapisany: {path}{RESET}")


# ─────────────────────────────────────────────
#  Zarzadzanie kluczami
# ─────────────────────────────────────────────
def _save_to_env(name: str, value: str):
    import platform
    os.environ[name] = value
    if platform.system() == "Windows":
        try:
            import winreg, ctypes
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
            winreg.CloseKey(k)
            ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 2, 5000, None)
            print(f"{GREEN}  [+] Zapisano {name} w rejestrze Windows{RESET}")
            print(f"{YELLOW}  [!] Uruchom nowy terminal aby zmienna dzialala globalnie{RESET}")
        except Exception as e:
            print(f"{YELLOW}  [!] Blad rejestru: {e}{RESET}")
    else:
        line = f'\nexport {name}="{value}"\n'
        for rc in ["~/.bashrc", "~/.zshrc"]:
            p = os.path.expanduser(rc)
            if os.path.exists(p) and name not in open(p).read():
                open(p, "a").write(line)
                print(f"{GREEN}  [+] Zapisano {name} w {rc}{RESET}")
                return
        open(os.path.expanduser("~/.bashrc"), "a").write(line)


def _prompt_save(name: str, value: str, filename: str):
    print(f"\n{WHITE}  Jak zapisac?{RESET}")
    print(f"  {CYAN}[1]{RESET} Zmienna srodowiskowa na stale (rejestr Windows / ~/.bashrc)")
    print(f"  {CYAN}[2]{RESET} Plik {filename} obok skryptu")
    print(f"  {CYAN}[3]{RESET} Tylko na te sesje")
    try:
        choice = input("  Wybierz [1/2/3]: ").strip()
    except (EOFError, KeyboardInterrupt):
        choice = "3"
    if choice == "1":
        _save_to_env(name, value)
    elif choice == "2":
        fp = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
        open(fp, "w").write(value)
        print(f"{GREEN}  [+] Zapisano: {fp}{RESET}")
    else:
        print(f"{DIM}  [*] Uzywam tylko w tej sesji{RESET}")
    os.environ[name] = value


def get_steam_key(cli_value: str) -> str:
    for v in [cli_value, os.environ.get("STEAM_API_KEY", "")]:
        if v and v.strip():
            return v.strip()
    fp = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".steam_api_key")
    if os.path.exists(fp):
        k = open(fp).read().strip()
        if k:
            print(f"{DIM}[*] Klucz Steam z .steam_api_key{RESET}")
            return k
    print(f"\n{YELLOW}[?] Steam API Key:{RESET}")
    print(f"    {CYAN}https://steamcommunity.com/dev/apikey{RESET}\n")
    try:
        key = input(f"{WHITE}  Wklej Steam API Key: {RESET}").strip()
    except (EOFError, KeyboardInterrupt):
        return ""
    if key:
        _prompt_save("STEAM_API_KEY", key, ".steam_api_key")
    return key


# ─────────────────────────────────────────────
#  Banner
# ─────────────────────────────────────────────
def print_banner():
    print(f"""
{RED}╔══════════════════════════════════════════════════════╗
║  DayZ Fake Server Scanner v3.0                       ║
║  {YELLOW}Mapy: chernarusplus, chernarus2035, enoch, namalsk{RED}   ║
║  {WHITE}Bez UDP — czysta analiza Steam API{RED}                    ║
╚══════════════════════════════════════════════════════╝{RESET}
""")


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────
def main():
    global FAKE_SIGNATURES, KNOWN_REDIRECT_IPS
    print_banner()

    parser = argparse.ArgumentParser(description="DayZ Fake Server Scanner v3.0")
    parser.add_argument("--api-key", "-k",
        default=os.environ.get("STEAM_API_KEY", ""),
        help="Steam Web API Key (lub zmienna STEAM_API_KEY)")
    parser.add_argument("--output", "-o",
        default="dayz_fake_servers.csv",
        help="Plik wyjsciowy CSV (domyslnie: dayz_fake_servers.csv)")
    parser.add_argument("--json",
        help="Plik wyjsciowy JSON")
    parser.add_argument("--max-servers", "-m",
        type=int, default=20000,
        help="Maks. serwerow do pobrania (domyslnie: 20000)")
    parser.add_argument("--ip",
        help="Sprawdz konkretny IP (np. 70.34.249.235) lub IP:port")
    parser.add_argument("--add-ip",
        help="Dodaj znany redirect IP do listy")
    parser.add_argument("--no-probe", action="store_true",
        help="Nie odpytuj A2S_RULES (szybciej, ale nie pokaze adresu redirect)")
    parser.add_argument("--no-save", action="store_true",
        help="Nie zapisuj wynikow do pliku")
    parser.add_argument("--show-legit", action="store_true",
        help="Pokazuj tez legitymne serwery")

    args = parser.parse_args()

    if args.add_ip:
        KNOWN_REDIRECT_IPS.add(args.add_ip)
        print(f"{CYAN}[+] Dodano redirect IP: {args.add_ip}{RESET}")

    key = get_steam_key(args.api_key)
    if not key:
        print(f"{RED}[-] Brak klucza Steam API{RESET}")
        sys.exit(1)

    # Tryb: konkretny IP lub IP:port
    if args.ip:
        filter_ip = args.ip.split(":")[0] if ":" in args.ip else args.ip
        servers   = fetch_steam(key, max_servers=500, filter_ip=filter_ip)

        if ":" in args.ip:
            port  = int(args.ip.split(":")[1])
            match = [s for s in servers if s.ip == filter_ip and s.port == port]
            if match:
                srv = match[0]
                print_server_detail(srv)
                if srv.is_fake and not args.no_probe:
                    print(f"{CYAN}[*] Odpytuję A2S_RULES...{RESET}")
                    rules = a2s_rules(srv.ip, srv.port)
                    target, mod = find_redirect_target(rules)
                    if target:
                        print(f"  {RED}REDIRECT -> {MAGENTA}{target}{RESET}"
                              + (f"  {DIM}(mod: {mod}){RESET}" if mod else ""))
                    elif rules:
                        print(f"  {YELLOW}Brak redirect target w rules{RESET}")
                        for k, v in list(rules.items())[:10]:
                            print(f"  {DIM}{k} = {v}{RESET}")
                    else:
                        print(f"  {YELLOW}A2S_RULES timeout{RESET}")
            else:
                print(f"{YELLOW}[!] Nie znaleziono {args.ip}{RESET}")
        else:
            redirect_targets = {}
            if not args.no_probe:
                fake = [s for s in servers if s.is_fake]
                if fake:
                    redirect_targets = probe_redirect_targets(fake, max_probes=5)
            print_results(servers, redirect_targets)

        if not args.no_save:
            fake = [s for s in servers if s.is_fake]
            if fake:
                save_csv(servers, args.output)
                if args.json:
                    save_json(servers, args.json)
        return

    # Tryb: pelne skanowanie
    servers = fetch_steam(key, args.max_servers)

    # Odpytaj A2S_RULES na kilku fake serwerach zeby dowiedziec sie na co redirectuja
    redirect_targets = {}
    if not args.no_probe:
        fake = [s for s in servers if s.is_fake]
        if fake:
            print(f"\n{CYAN}[*] Odpytuję A2S_RULES żeby ustalić adresy redirect...{RESET}")
            redirect_targets = probe_redirect_targets(fake, max_probes=8, timeout=2.5)

    print_results(servers, redirect_targets)

    if not args.no_save:
        fake = [s for s in servers if s.is_fake]
        if fake:
            save_csv(servers, args.output)
            if args.json:
                save_json(servers, args.json)

    print(f"{GREEN}[+] Gotowe.{RESET}\n")


if __name__ == "__main__":
    main()