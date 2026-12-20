#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# MTProto & SOCKS5 Proxy Collector v4.2
# - FIX: регион определяется по GeoIP (ISO-коду страны), а не только по домену в secret
# - FIX: GeoIP: maxminddb.open_database + fallback на geoip2
# - Расширенный фильтр подозрительных портов (Tomcat, Minecraft, RDP…)
# - Расширенный ALLOWED_COUNTRIES: Азия, Ближний Восток, Мексика
# - FIX: seen-кэш учитывает secret
# - FIX: decode_domain корректно пропускает 34 символа (ee + 32 hex secret) перед чтением домена
# - ADD: источники kort0881/telegram-proxy-collector (regional + all + socks5)
# - ADD: MANUAL_PROXIES — всегда проверяемые прокси
# - ADD: SOCKS5 handshake — не-SOCKS5 сервера отсеиваются
# - ADD: --seen-ttl 0 полностью отключает seen-кэш (ни чтения, ни записи)
# - ADD: data/proxy_history.json — история для AI-аналитики
# - ADD: verified/source_stats.json — реальная добыча каждого источника

import requests
import re
import socket
import concurrent.futures
import time
import random
from datetime import datetime, timezone, timedelta
import json
import os
import argparse
from typing import Optional, Set, List, Dict, Any, Tuple
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# ---------- GEOIP ----------
geoip_reader = None
GEOIP_MODE = None

try:
    import maxminddb
    _HAS_MAXMIND = hasattr(maxminddb, 'open_database')
except ImportError:
    maxminddb = None
    _HAS_MAXMIND = False

try:
    from geoip2.database import Reader as GeoIP2Reader
    _HAS_GEOIP2 = True
except ImportError:
    GeoIP2Reader = None
    _HAS_GEOIP2 = False

# ------------------ НАСТРОЙКИ ------------------
RU_DOMAINS = ['.ru', 'yandex', 'vk.com', 'mail.ru', 'ok.ru', 'dzen', 'rutube', 'sber', 'tinkoff', 'vtb', 'gosuslugi', 'nalog', 'mos.ru', 'ozon', 'wildberries', 'avito', 'kinopoisk', 'mts', 'beeline']
US_DOMAINS = ['.us', '.nyc', '.la', '.sf', '.dallas', 'amazonaws.com', 'digitalocean.com', '.gov', 'cloudflare.com']
ASIA_DOMAINS = ['.asia', '.jp', '.cn', '.sg', '.hk', '.kr', '.in', '.tw', '.ph', '.my', '.id', '.vn', '.th']
BLOCKED = ['instagram', 'facebook', 'twitter', 'bbc', 'meduza', 'linkedin', 'torproject']

# ISO-коды стран → регион сайта
RU_COUNTRIES   = {'RU', 'BY', 'KZ', 'UA', 'MD', 'AM', 'GE', 'AZ', 'UZ', 'KG', 'TJ', 'TM'}
US_COUNTRIES   = {'US', 'CA', 'MX'}
ASIA_COUNTRIES = {'JP', 'KR', 'SG', 'HK', 'IN', 'TW', 'PH', 'MY', 'ID', 'VN', 'TH', 'MN',
                  'CN', 'MO', 'AE', 'SA', 'IL', 'PK', 'BD', 'NP', 'LK', 'KH', 'MM', 'LA', 'BN'}

# Порты, которые НЕ бывают MTProto
SUSPICIOUS_PORTS = {
    21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 161, 162,
    389, 445, 465, 514, 587, 631, 993, 995,
    1433, 1521, 2049, 3306, 5432, 5900, 6379, 9200, 11211, 27017,
    80, 1080, 3389,
    8009, 8080, 8443, 25565,
}

ALLOWED_COUNTRIES = {
    'RU','BY','KZ','UA','MD','AM','GE','AZ','UZ','KG','TJ','TM',
    'DE','NL','FI','GB','FR','SE','PL','CZ','AT','CH','IT','ES',
    'NO','DK','BE','IE','LU','EE','LV','LT','PT','GR','RO','BG',
    'HU','SK','SI','HR','RS','TR',
    'CA','US','MX',
    'JP','KR','SG','HK','IN','TW','PH','MY','ID','VN','TH','MN',
    'CN','MO','AE','SA','IL','PK','BD','NP','LK','KH','MM','LA','BN',
}

# ---------- Ручные прокси (проверяются всегда) ----------
MANUAL_PROXIES = [
    "tg://proxy?server=iriguchi.proxy.rlwy.net&port=45066&secret=eebb8410139359861806644276b18735327777772e636c6f7564666c6172652e636f6d",
    "tg://proxy?server=shortline.proxy.rlwy.net&port=36077&secret=ee31fcc7de872ddee361f1217d9a0377e17777772e636c6f7564666c6172652e636f6d",
    "tg://proxy?server=monorail.proxy.rlwy.net&port=52938&secret=654e03cc7529c0da7164ecad503d9d0d",
    "tg://proxy?server=monorail.proxy.rlwy.net&port=52938&secret=dd654e03cc7529c0da7164ecad503d9d0d",
    "tg://proxy?server=ballast.proxy.rlwy.net&port=31126&secret=e8fa724103180483b35921b1d926118a",
    # из issues #64 (NormOne, 26.10.2026)
    "tg://proxy?server=tg.normone.cc&port=443&secret=ee8e1b968cc826dbb4c2d6f288b4313d337777772e676f6f676c652e636f6d",
    "tg://proxy?server=proxy-a.normone.cc&port=8444&secret=ee0579c89b293b8ed2cc6cf535da97b28a706574726f766963682e7275",
    "tg://proxy?server=proxy-b.normone.cc&port=9443&secret=ddae0e2ca6e12d135fe03ae3bac49ce415",
    "tg://proxy?server=proxy-c.normone.cc&port=10443&secret=ee248678d3439f2b14508773c98c3b46787777772e6d6963726f736f66742e636f6d",
    # из issue #66 (apteka81, 22.11.2026)
    "tg://proxy?server=mt-sw.alex-photo-notes.pl&port=443&secret=ee7e6b2fd41ef1ea857afe29d6b303c5f17777772e676f6f676c652e636f6d",
    # из issue #67 (marnelle1, 19.12.2026)
    "tg://proxy?server=edge.turboass.live&port=443&secret=ee51116f4018a2b3dfc9bda286c52afe9f656467652e747572626f6173732e6c697665",
]

# ---------- Источники ----------
SOURCES = [
    # --- твой репозиторий kort0881/telegram-proxy-collector ---
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_ru.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_eu.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_us.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_asia.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_all_mtproto.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_all.txt",

    # --- внешние источники ---
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
    "https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/refs/heads/master/all_proxies.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
    "https://mtpro.xyz/api/?type=mtproto",
    "https://mtpro.xyz/api/?type=mtproto-ru",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/tg/mtproto.txt",
    "https://raw.githubusercontent.com/Freedom-Guard/Proxy/main/proxies/mtproto.txt",
    "https://raw.githubusercontent.com/securemanager/MTPROTO/main/proxies.txt",
    "https://raw.githubusercontent.com/seriyps/mtproto_proxy/master/proxies.txt",
    "https://raw.githubusercontent.com/MTProto/MTProtoProxy/master/proxies/mtproto.txt",
    "https://raw.githubusercontent.com/mtProtoProxy/MTProxy-official/master/proxies.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no1.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no2.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no3.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no4.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no5.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no6.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no7.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no8.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no9.txt",
    "https://raw.githubusercontent.com/V2RAYCONFIGSPOOL/TELEGRAM_PROXY_SUB/refs/heads/main/telegram_proxy_no10.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGProto/refs/heads/main/proxies.txt",
    "https://raw.githubusercontent.com/iwh3n/tg-proxy/refs/heads/main/proxys/All_Proxys.txt",
    "https://raw.githubusercontent.com/kubiknubika/my-tg-proxies/refs/heads/main/data/proxies.json",
    "https://raw.githubusercontent.com/shablin/mtproto-proxy/refs/heads/main/data/valid_proxy.json",
    "https://raw.githubusercontent.com/helptmoop/Free-Telegram-Proxies/refs/heads/main/global-iran-russia-proxies.txt",
    "https://raw.githubusercontent.com/helptmoop/Free-Telegram-Proxies/refs/heads/main/turkmenistan-global-iran-russia.txt",
    "https://raw.githubusercontent.com/Argh94/Proxy-List/refs/heads/main/MTProto.txt",
    "https://raw.githubusercontent.com/McDaived/ProxyDaiv/refs/heads/main/public/proxies.json",
    "https://raw.githubusercontent.com/klondike0x/mtp4tg-proxies/refs/heads/main/all_proxies.txt",
    "https://raw.githubusercontent.com/weltimistar777-crypto/MTProxy/refs/heads/main/proxy.txt",
    "https://raw.githubusercontent.com/Therealwh/MTPproxyLIST/refs/heads/main/verified/proxy_all_verified.txt",
    "https://raw.githubusercontent.com/Therealwh/MTPproxyLIST/refs/heads/main/verified/proxy_all_tme_verified.txt",
    "https://raw.githubusercontent.com/Airuop/MTProtoCollector/refs/heads/main/proxy/mtproto.json",
    "https://raw.githubusercontent.com/blog1703/tgonline/refs/heads/main/proxies.txt",
    # из issue #40 (VestraNet-Nodes, 310 прокси на 18.11)
    "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/refs/heads/main/protocols/mtproto.txt",
    "https://moonlunavpn.com/proxies.txt",
    "https://moonlunavpn.com/proxies.json",
    "https://tgmtproxy.github.io/mtproxy/proxies.txt",
    "https://tgmtproxy.github.io/mtproxy/proxies.json",
    # из issue #68 (Quki, 20.12.2026): живой список проверенных прокси (tg1/tg3/tg4/tatu)
    "https://board-02.quki-hub.com:8443/proxy/list.txt",
]

SOCKS_SOURCES = [
    # --- твой репозиторий ---
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/socks5.txt",

    # --- внешние ---
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks5.txt",
    "https://gist.githubusercontent.com/December000/fd23d2530ffc29264297a5e687a79ecd/raw/all.yaml",
    "https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/proxy.txt",
    "https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/public/proxies.json",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/refs/heads/main/proxies/all/data.txt",
]

# ---------- Пути выходных данных ----------
HISTORY_FILE = os.path.join('data', 'proxy_history.json')
HISTORY_MAX = 2000  # потолок накопленной истории (записей)

# ---------- Регэкспы MTProto (единый источник правды) ----------
# (pattern, flags) — флаги у формата host:port:secret отличаются, поэтому они в паре
MTPROTO_PATTERNS = [
    (r'tg://proxy\?server=([^&\s]+)&port=(\d+)&secret=([A-Za-z0-9_=+/%-]+)', re.I),
    (r't\.me/proxy\?server=([^&\s]+)&port=(\d+)&secret=([A-Za-z0-9_=+/%-]+)', re.I),
    (r'([A-Za-z0-9\.-]+):(\d+):([A-Fa-f0-9]{16,})', 0),
]

# ---------- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ----------
def _valid_port(p: str) -> bool:
    try:
        return 1 <= int(p) <= 65535
    except ValueError:
        return False

def _check_socks5_handshake(host: str, port: int, timeout: float,
                            auth: Optional[Tuple[Optional[str], Optional[str]]] = None) -> bool:
    """Проверяет, что на порту действительно SOCKS5.

    Поддерживает метод 0x00 (no-auth) и 0x02 (username/password, RFC 1929).
    SOCKS5 с обязательной авторизацией раньше отсеивался целиком — теперь
    проверяется, если креды есть в источнике; без кредов такой прокси не проходит.
    """
    user, pw = (auth or (None, None))
    has_auth = bool(user) and pw is not None
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            methods = b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"
            s.sendall(methods)
            resp = s.recv(2)
            if len(resp) != 2 or resp[0] != 5:
                return False
            method = resp[1]
            if method == 0x00:
                return True
            if method == 0x02 and has_auth:
                u = str(user).encode("utf-8")[:255]
                p = str(pw).encode("utf-8")[:255]
                s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                ok = s.recv(2)
                return len(ok) == 2 and ok[0] == 1 and ok[1] == 0
            return False
    except (socket.timeout, socket.error, OSError):
        return False

def _is_blocked(secret: str, domain: Optional[str]) -> bool:
    return len(secret) < 16 or (domain and any(b in domain for b in BLOCKED))

def _region_from_country(iso_code: Optional[str]) -> str:
    if not iso_code:
        return 'eu'
    code = iso_code.upper()
    if code in RU_COUNTRIES:   return 'ru'
    if code in US_COUNTRIES:   return 'us'
    if code in ASIA_COUNTRIES: return 'asia'
    return 'eu'

def _detect_region(domain: Optional[str]) -> str:
    if not domain:
        return 'eu'
    d = domain.lower()
    if any(m in d for m in RU_DOMAINS):   return 'ru'
    if any(m in d for m in US_DOMAINS):   return 'us'
    if any(m in d for m in ASIA_DOMAINS): return 'asia'
    return 'eu'

def decode_domain(secret: str) -> Optional[str]:
    """
    MTProto secret формата 'ee...':
      'ee' (2 hex) + 32 hex-символа secret (16 байт) + hex-encoded domain.
    Домен начинается с позиции 34.
    """
    if not secret:
        return None
    s = secret.lower()
    if not s.startswith('ee') or len(s) <= 34:
        return None
    try:
        hex_domain = s[34:]
        chars = []
        for i in range(0, len(hex_domain) - 1, 2):
            pair = hex_domain[i:i+2]
            if len(pair) < 2:
                break
            v = int(pair, 16)
            if v == 0:
                break
            if 32 <= v <= 126:
                chars.append(chr(v))
            else:
                break
        domain = ''.join(chars).strip().lower()
        return domain or None
    except (ValueError, IndexError):
        return None

def _load_geoip(path: str):
    global GEOIP_MODE
    if _HAS_MAXMIND:
        try:
            reader = maxminddb.open_database(path)
            GEOIP_MODE = 'maxminddb'
            return reader
        except Exception as e:
            print(f'⚠️ maxminddb.open_database не сработал: {e}')
    if _HAS_GEOIP2:
        try:
            reader = GeoIP2Reader(path)
            GEOIP_MODE = 'geoip2'
            return reader
        except Exception as e:
            print(f'⚠️ geoip2.Reader не сработал: {e}')
    return None

def _geo_country(host: str) -> Optional[str]:
    if geoip_reader is None:
        return None
    try:
        info = geoip_reader.get(host)
        if not info:
            return None
        if GEOIP_MODE == 'maxminddb':
            return (info.get('country') or {}).get('iso_code')
        if GEOIP_MODE == 'geoip2':
            return info.country.iso_code if info.country else None
    except Exception:
        return None
    return None

def get_proxies_from_text(text: str) -> Set[Tuple[str, str, int, Any]]:
    proxies = set()
    mtproto_ips = set()

    for pattern, flags in MTPROTO_PATTERNS:
        for h, p, s in re.findall(pattern, text, flags):
            if _valid_port(p):
                proxies.add(('mtproto', h, int(p), s)); mtproto_ips.add((h, int(p)))
    for h, p, u, pw in re.findall(r'tg://socks\?server=([^&\s]+)&port=(\d+)(?:&(?:user|username)=([^&\s]*))?(?:&(?:pass|password)=([^&\s]*))?', text, re.I):
        if _valid_port(p):
            proxies.add(('socks5', h, int(p), (u or None, pw or None)))
    for u, pw, h, p in re.findall(r'socks5://(?:([^:@]+):([^@]+)@)?([A-Za-z0-9\.-]+):(\d+)', text, re.I):
        if _valid_port(p):
            proxies.add(('socks5', h, int(p), (u or None, pw or None)))
    for match in re.findall(r'(socks5)://([\d.]+):(\d+):\w+', text, re.I):
        ip, port = match[1], match[2]
        if _valid_port(port):
            proxies.add(('socks5', ip, int(port), (None, None)))

    txt = text.strip()
    if txt.startswith('[') or txt.startswith('{'):
        try:
            data = json.loads(txt)
            items = data if isinstance(data, list) else [data]
            for item in items:
                if not isinstance(item, dict): continue
                if 'host' in item and 'port' in item and 'secret' in item:
                    h, p, s = item['host'], str(item['port']), str(item['secret'])
                    if _valid_port(p):
                        proxies.add(('mtproto', h, int(p), s)); mtproto_ips.add((h, int(p)))
                elif 'socks5' in str(item).lower() and ('ip' in item or 'host' in item) and 'port' in item:
                    h = item.get('ip') or item.get('host')
                    if h is None: continue
                    p = str(item['port'])
                    if _valid_port(p):
                        proxies.add(('socks5', h, int(p), (None, None)))
        except json.JSONDecodeError:
            pass

    if 'proxies:' in txt:
        try:
            import yaml
            data = yaml.safe_load(text)
            if isinstance(data, dict) and 'proxies' in data:
                for item in data['proxies']:
                    if item.get('type') == 'socks5':
                        server, port = item.get('server'), str(item.get('port'))
                        if server and port and _valid_port(port):
                            proxies.add(('socks5', server, int(port), (None, None)))
        except (ImportError, Exception):
            pass

    return proxies

def fetch_source(session: requests.Session, url: str, timeout: int = 15) -> str:
    for attempt in range(3):
        try:
            r = session.get(url, timeout=timeout)
            if r.status_code == 200:
                return r.text
        except requests.Timeout:
            logger.debug(f"Timeout fetching {url} (attempt {attempt + 1})")
        except requests.RequestException as exc:
            logger.debug(f"Error fetching {url} (attempt {attempt + 1}): {exc}")
        time.sleep(0.5 * (2 ** attempt))
    return ''

def _hist_key(rec: Dict[str, Any]) -> Tuple:
    return (rec.get('type'), rec.get('host'), rec.get('port'), rec.get('secret'))


def check_proxy_tcp(p: Tuple[str, str, int, Any], timeout: float) -> Optional[Dict[str, Any]]:
    typ, host, port, extra = p
    host = str(host).strip()
    if not host:
        return None
    # Отсекаем хосты, на которых падает idna-кодирование в getaddrinfo
    # (пустая метка, метка >63, недопустимые символы): UnicodeError не OSError.
    _labels = host.rstrip('.').split('.')
    if any(not lab or len(lab) > 63 for lab in _labels):
        return None
    try:
        host.encode('idna')
    except UnicodeError:
        return None

    if typ == 'mtproto' and port in SUSPICIOUS_PORTS and _cache_key(p) not in MANUAL_KEYS:
        return None

    country = None
    if geoip_reader is not None:
        country = _geo_country(host)
        if country and country.upper() not in ALLOWED_COUNTRIES:
            return None

    if typ == 'mtproto':
        secret = extra
        domain = decode_domain(secret)
        if _is_blocked(secret, domain):
            return None
        link = f'tg://proxy?server={host}&port={port}&secret={secret}'
        if domain:
            region = _detect_region(domain)
        else:
            region = _region_from_country(country)
        domain_str = domain or ''
    else:
        link = f'tg://socks?server={host}&port={port}'
        if isinstance(extra, tuple) and len(extra) == 2 and extra[0]:
            from urllib.parse import quote
            link += f'&user={quote(str(extra[0]), safe="")}'
            if extra[1] is not None:
                link += f'&pass={quote(str(extra[1]), safe="")}'
        region = _region_from_country(country)
        domain_str = ''

    try:
        start = time.time()
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
        ping = round(time.time() - start, 3)
        if typ == 'socks5':
            creds = extra if isinstance(extra, tuple) and len(extra) == 2 else (None, None)
            if not _check_socks5_handshake(host, port, timeout, creds):
                return None
        return {
            'type': typ, 'host': host, 'port': port,
            'secret': extra if typ == 'mtproto' else None,
            'link': link, 'ping': ping, 'region': region,
            'domain': domain_str, 'method': 'TCP_OK', 'probe_resistant': False,
        }
    except (socket.timeout, socket.error, OSError, TypeError, ValueError):
        return None

def deduplicate_and_sort(proxies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    unique = []
    for p in proxies:
        key = (p['type'], p['host'], p['port'], p.get('secret'))
        if key not in seen:
            seen.add(key)
            unique.append(p)
    unique.sort(key=lambda x: (
        0 if (x['type'] == 'mtproto' and x.get('probe_resistant', False)) else 1 if x['type'] == 'mtproto' else 2,
        x['ping']
    ))
    return unique

def load_local_proxies(file_path: str) -> Set[Tuple[str, str, int, Any]]:
    if not os.path.isfile(file_path):
        return set()
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            proxies = get_proxies_from_text(f.read())
        print(f"✓ Загружено {len(proxies)} прокси из {file_path}")
        return proxies
    except IOError as e:
        print(f"✗ Ошибка чтения {file_path}: {e}")
        return set()

# ---------- SEEN-КЭШ ----------
def _cache_key(p) -> Tuple:
    if len(p) >= 4:
        extra = p[3]
        if isinstance(extra, str):
            return (p[0], p[1], p[2], extra)
        if isinstance(extra, tuple):
            return (p[0], p[1], p[2], f"{extra[0] or ''}:{extra[1] or ''}")
    return (p[0], p[1], p[2], '')

# Ключи прокси из MANUAL_PROXIES — для них фильтр SUSPICIOUS_PORTS не применяется
MANUAL_KEYS: Set[Tuple] = {_cache_key(p) for p in get_proxies_from_text('\n'.join(MANUAL_PROXIES))}

def load_seen(path: str, ttl_hours: int = 48) -> Set[Tuple]:
    if ttl_hours <= 0:
        return set()
    if not path or not os.path.isfile(path):
        return set()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except Exception as e:
        print(f'⚠️ Не удалось прочитать seen-кэш: {e}')
        return set()

    seen_set = set()
    now = datetime.now(timezone.utc)

    for item in data.get('seen', []):
        if isinstance(item, dict) and 'k' in item and 'ts' in item:
            try:
                ts = datetime.fromisoformat(item['ts'].replace('Z', '+00:00'))
                if now - ts <= timedelta(hours=ttl_hours) and len(item['k']) >= 4:
                    seen_set.add(tuple(item['k']))
            except Exception:
                pass
    return seen_set

def save_seen(path: str, seen):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        keys = list(seen)[-100000:]
        now = datetime.now(timezone.utc).isoformat()
        payload = {'seen': [{'k': list(k), 'ts': now} for k in keys]}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(payload, f)
        print(f'💾 Seen-кэш сохранён: {len(keys)} записей')
    except Exception as e:
        print(f'⚠️ Не удалось сохранить seen-кэш: {e}')

# ---------- MAIN ----------
def run(args):
    global geoip_reader

    start_time = time.time()
    print('🚀 MTProxy Collector v4.2')
    print('=' * 48)

    if args.geoip and os.path.exists(args.geoip):
        geoip_reader = _load_geoip(args.geoip)
        if geoip_reader is not None:
            print(f"✅ geoip.dat загружен ({GEOIP_MODE}) из {args.geoip}")
        else:
            print("⚠️ Не удалось загрузить geoip.dat, проверка по стране отключена")
    else:
        print("⚠️ geoip.dat не указан или не найден, проверка по стране отключена.")

    os.makedirs(args.output_dir, exist_ok=True)

    session = requests.Session()
    session.headers.update({
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
    })

    all_raw: Set[Tuple[str, str, int, Any]] = set()
    source_stats: Dict[str, Dict[str, Any]] = {}

    print('\n📥 Сбор MTProto...')
    for url in SOURCES:
        name = (url.split('/')[-1] or url.split('/')[-2])[:42]
        text = fetch_source(session, url)
        if text:
            ext = get_proxies_from_text(text)
            cnt = sum(1 for x in ext if x[0] == 'mtproto')
            all_raw.update(ext)
            source_stats[url] = {'stage': 'mtproto', 'mtproto': cnt,
                                 'socks5': sum(1 for x in ext if x[0] == 'socks5'),
                                 'total': len(ext), 'ok': True}
            print(f'  ✓ {name:<42} +{cnt} MTProto')
        else:
            source_stats[url] = {'stage': 'mtproto', 'mtproto': 0, 'socks5': 0, 'total': 0, 'ok': False}
            print(f'  ✗ {name:<42} недоступен')

    print('\n📥 Сбор SOCKS5...')
    for url in SOCKS_SOURCES:
        name = (url.split('/')[-1] or url.split('/')[-2])[:42]
        text = fetch_source(session, url)
        if text:
            ext = get_proxies_from_text(text)
            cnt = sum(1 for x in ext if x[0] == 'socks5')
            all_raw.update(ext)
            source_stats[url] = {'stage': 'socks5', 'mtproto': sum(1 for x in ext if x[0] == 'mtproto'),
                                 'socks5': cnt, 'total': len(ext), 'ok': True}
            print(f'  ✓ {name:<42} +{cnt} SOCKS5')
        else:
            source_stats[url] = {'stage': 'socks5', 'mtproto': 0, 'socks5': 0, 'total': 0, 'ok': False}
            print(f'  ✗ {name:<42} недоступен')

    # MANUAL_PROXIES — всегда
    if MANUAL_PROXIES:
        manual_parsed = get_proxies_from_text('\n'.join(MANUAL_PROXIES))
        all_raw.update(manual_parsed)
        print(f'\n📌 MANUAL_PROXIES: +{len(manual_parsed)} (из {len(MANUAL_PROXIES)} строк)')

    if args.manual:
        all_raw.update(load_local_proxies(args.manual))

    print(f'\n🧩 Уникальных прокси всего: {len(all_raw)}')
    unique_raw = len(all_raw)
    if not all_raw:
        print('\n⚠️ Нет прокси. Завершение.')
        return

    seen = load_seen(args.seen_file, ttl_hours=args.seen_ttl)
    if seen:
        print(f'📦 Загружено {len(seen)} ранее проверенных прокси из кэша (TTL {args.seen_ttl}ч)')

    fresh_raw = {p for p in all_raw if _cache_key(p) not in seen}
    skipped = len(all_raw) - len(fresh_raw)
    if skipped:
        print(f'♻️ Пропущено (уже проверялись): {skipped}')
    all_raw = fresh_raw

    if args.max_check and len(all_raw) > args.max_check:
        all_raw = set(random.sample(list(all_raw), args.max_check))
        print(f'⚠️ Ограничено до {args.max_check} случайных прокси')

    if not all_raw:
        print('\n⚠️ Нечего проверять после фильтрации. Завершение.')
        return

    if args.dry_run:
        print('\n🧪 DRY-RUN: собрано прокси, TCP-проверка пропущена.')
        print(f'   Уникальных прокси: {len(all_raw)}')
        print(f"   MTProto: {sum(1 for x in all_raw if x[0] == 'mtproto')}")
        print(f"   SOCKS5: {sum(1 for x in all_raw if x[0] == 'socks5')}")
        return

    print(f'\n⚡ Проверка {len(all_raw)} прокси (TCP ping)...\n')
    valid = []
    checked = 0
    total = len(all_raw)
    failed_probes = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(check_proxy_tcp, p, args.timeout): p for p in all_raw}
        for f in concurrent.futures.as_completed(futures):
            try:
                res = f.result()
            except Exception as e:  # один битый прокси не должен ронять весь прогон
                res = None
                failed_probes.append((futures[f], repr(e)))
            checked += 1
            if res:
                valid.append(res)
            if checked % 500 == 0 or checked == total:
                print(f'  [{checked}/{total}] {checked/total*100:.0f}% | найдено: {len(valid)}')

    if failed_probes:
        print(f'\n⚠️ Пропущено из-за ошибок проверки: {len(failed_probes)}')
        for p, err in failed_probes[:10]:
            print(f'   {p[0]} {p[1]}:{p[2]} — {err}')
        if len(failed_probes) > 10:
            print(f'   ... и ещё {len(failed_probes) - 10}')

    updated_seen = seen | {_cache_key(p) for p in all_raw}
    if args.seen_ttl > 0:
        save_seen(args.seen_file, updated_seen)
    else:
        print('📦 Seen-кэш отключён (--seen-ttl 0): не читаем и не пишем')

    if not valid:
        print('\n⚠️ Рабочих прокси не найдено.')
        return

    valid = deduplicate_and_sort(valid)
    mtproto_ru   = [x for x in valid if x['type'] == 'mtproto' and x['region'] == 'ru']
    mtproto_eu   = [x for x in valid if x['type'] == 'mtproto' and x['region'] == 'eu']
    mtproto_us   = [x for x in valid if x['type'] == 'mtproto' and x['region'] == 'us']
    mtproto_asia = [x for x in valid if x['type'] == 'mtproto' and x['region'] == 'asia']
    socks5       = [x for x in valid if x['type'] == 'socks5']

    top = args.top if args.top > 0 else len(valid)
    utc = datetime.now(timezone.utc)

    print(f'\n💾 Сохранение в {args.output_dir}/...')

    all_proxies = mtproto_ru[:top] + mtproto_eu[:top] + mtproto_us[:top] + mtproto_asia[:top] + socks5[:top]
    all_proxies.sort(key=lambda x: (x['region'], x['ping']))

    # История для AI-аналитики — НАКАПЛИВАЕМ между прогонами, а не перезаписываем
    try:
        hist_dir = os.path.dirname(HISTORY_FILE)
        if hist_dir:
            os.makedirs(hist_dir, exist_ok=True)
        merged: Dict[Tuple, Dict[str, Any]] = {}
        try:
            with open(HISTORY_FILE, 'r', encoding='utf-8') as f:
                for rec in json.load(f):
                    if isinstance(rec, dict):
                        merged[_hist_key(rec)] = rec
        except (OSError, ValueError, TypeError):
            merged = {}
        old_count = len(merged)
        for rec in valid[:top]:
            merged[_hist_key(rec)] = dict(rec, seen_at=utc.isoformat())
        items = list(merged.values())[-HISTORY_MAX:]
        with open(HISTORY_FILE, 'w', encoding='utf-8') as f:
            json.dump(items, f, indent=2, ensure_ascii=False)
        print(f'🧠 История для AI-аналитики: было {old_count}, стало {len(items)} записей → {HISTORY_FILE}')
    except OSError as e:
        print(f'⚠️ Не удалось записать историю: {e}')

    files_data = {
        'proxy_ru_verified.txt':   (mtproto_ru[:top],   f'# MTProto RU ({len(mtproto_ru[:top])})\n# Updated: {utc}\n\n'),
        'proxy_eu_verified.txt':   (mtproto_eu[:top],   f'# MTProto EU ({len(mtproto_eu[:top])})\n# Updated: {utc}\n\n'),
        'proxy_us_verified.txt':   (mtproto_us[:top],   f'# MTProto US ({len(mtproto_us[:top])})\n# Updated: {utc}\n\n'),
        'proxy_asia_verified.txt': (mtproto_asia[:top], f'# MTProto ASIA ({len(mtproto_asia[:top])})\n# Updated: {utc}\n\n'),
        'socks5_proxies.txt':      (socks5[:top],       f'# SOCKS5 ({len(socks5[:top])})\n# Updated: {utc}\n\n'),
        'proxy_all_tme_verified.txt': (all_proxies, f'# Verified Proxies t.me format ({len(all_proxies)})\n# Updated: {utc}\n\n'),
        'proxy_all.txt':           (all_proxies, f'# All proxies ({len(all_proxies)})\n# Updated: {utc}\n\n'),
        'proxy_all_verified.txt':  (all_proxies, f'# All verified proxies ({len(all_proxies)})\n# Updated: {utc}\n\n'),
        'proxy_links.txt':         (all_proxies, f'# Proxy links ({len(all_proxies)})\n# Updated: {utc}\n\n'),
        'proxy_links_clean.txt':   (all_proxies, f'# Clean proxy links ({len(all_proxies)})\n# Updated: {utc}\n\n'),
        'proxy_links_tme_clean.txt': (all_proxies, f'# Clean t.me proxy links ({len(all_proxies)})\n# Updated: {utc}\n\n'),
    }

    for filename, (data, header) in files_data.items():
        with open(f'{args.output_dir}/{filename}', 'w', encoding='utf-8') as f:
            f.write(header + '\n'.join(x['link'] for x in data))

    with open(f'{args.output_dir}/proxy_all_verified.json', 'w', encoding='utf-8') as f:
        json.dump(valid[:top], f, indent=2, ensure_ascii=False)

    with open(f'{args.output_dir}/proxies.json', 'w', encoding='utf-8') as f:
        json.dump(valid[:top], f, indent=2, ensure_ascii=False)

    stats = {
        "timestamp": utc.isoformat(),
        "total": len(valid),
        "by_region": {
            "ru": len(mtproto_ru), "eu": len(mtproto_eu),
            "us": len(mtproto_us), "asia": len(mtproto_asia),
            "socks5": len(socks5)
        },
        "top": top,
        "geoip_mode": GEOIP_MODE,
        "manual_count": len(MANUAL_PROXIES),
    }
    with open(f'{args.output_dir}/proxy_stats_verified.json', 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)

    with open(f'{args.output_dir}/source_stats.json', 'w', encoding='utf-8') as f:
        json.dump({
            "last_update": utc.isoformat(),
            "unique_collected": unique_raw,
            "checked": total,
            "valid": len(valid),
            "manual_count": len(MANUAL_PROXIES),
            "sources_ok": sum(1 for s in source_stats.values() if s.get('ok')),
            "sources_failed": sum(1 for s in source_stats.values() if not s.get('ok')),
            "sources": source_stats,
        }, f, indent=2, ensure_ascii=False)

    with open(f'{args.output_dir}/verification.log', 'w', encoding='utf-8') as f:
        f.write(f"Verification completed at {utc}\n")
        f.write(f"GeoIP mode: {GEOIP_MODE}\n")
        f.write(f"Total proxies checked: {total}\n")
        f.write(f"Valid proxies found: {len(valid)}\n")
        f.write(f"Top saved: {top}\n")
        f.write(f"Manual proxies: {len(MANUAL_PROXIES)}\n")

    domain_proxies = [p for p in all_proxies if p.get('domain')]
    with open(f'{args.output_dir}/proxy_domain_verified.txt', 'w', encoding='utf-8') as f:
        f.write(f"# Proxies with domain ({len(domain_proxies)})\n# Updated: {utc}\n\n")
        for p in domain_proxies:
            f.write(f"{p['link']} # domain: {p['domain']}\n")

    elapsed = round(time.time() - start_time, 1)
    print('=' * 48)
    print(f'✅ MTProto RU: {len(mtproto_ru)}  EU: {len(mtproto_eu)}  US: {len(mtproto_us)}  ASIA: {len(mtproto_asia)}  SOCKS5: {len(socks5)}')
    if mtproto_ru:   print(f'🏆 Лучший RU: {mtproto_ru[0]["host"]}:{mtproto_ru[0]["port"]} ({mtproto_ru[0]["ping"]}s)')
    if mtproto_eu:   print(f'🏆 Лучший EU: {mtproto_eu[0]["host"]}:{mtproto_eu[0]["port"]} ({mtproto_eu[0]["ping"]}s)')
    if mtproto_us:   print(f'🏆 Лучший US: {mtproto_us[0]["host"]}:{mtproto_us[0]["port"]} ({mtproto_us[0]["ping"]}s)')
    if mtproto_asia: print(f'🏆 Лучший ASIA: {mtproto_asia[0]["host"]}:{mtproto_asia[0]["port"]} ({mtproto_asia[0]["ping"]}s)')
    if socks5:       print(f'🏆 Лучший SOCKS5: {socks5[0]["host"]}:{socks5[0]["port"]} ({socks5[0]["ping"]}s)')
    print(f'⏱️ Время: {elapsed}s')
    print('=' * 48)

def main():
    parser = argparse.ArgumentParser(description="MTProto & SOCKS5 Proxy Collector v4.1")
    parser.add_argument('--timeout', type=float, default=2.0)
    parser.add_argument('--workers', type=int, default=100)
    parser.add_argument('--top', type=int, default=0)
    parser.add_argument('--output-dir', default='verified')
    parser.add_argument('--manual', type=str)
    parser.add_argument('--geoip', type=str)
    parser.add_argument('--max-check', type=int, default=30000)
    parser.add_argument('--seen-file', type=str, default='verified/seen.json')
    parser.add_argument('--seen-ttl', type=int, default=48)
    parser.add_argument('--dry-run', action='store_true', help='Only collect and parse proxies, skip TCP verification')
    args = parser.parse_args()
    run(args)

if __name__ == '__main__':
    main()
