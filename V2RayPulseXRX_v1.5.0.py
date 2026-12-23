import argparse
import copy
import base64
import hashlib
import html
import json
import logging
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile

from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from bs4 import BeautifulSoup


# ==========================================================
# V2RayPulseXRX
# Integrated collector + Xray tester + safe connection deduplication
# ==========================================================

APP_VERSION = "1.5.5"

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
LOGS = BASE / "logs"
TOOLS = BASE / "tools"

CHANNELS_FILE = BASE / "channels.txt"
DATABASE_FILE = BASE / "database.json"

ALL_FILE = DATA / "all_configs.txt"
GREEN_FILE = DATA / "all_configs_green.txt"

PROTOCOLS = ("vless", "vmess", "trojan", "ss")

ALL_PROTOCOL_FILES = {
    "vless": DATA / "all_vless.txt",
    "vmess": DATA / "all_vmess.txt",
    "trojan": DATA / "all_trojan.txt",
    "ss": DATA / "all_shadowsocks.txt",
}

GREEN_PROTOCOL_FILES = {
    "vless": DATA / "green_vless.txt",
    "vmess": DATA / "green_vmess.txt",
    "trojan": DATA / "green_trojan.txt",
    "ss": DATA / "green_shadowsocks.txt",
}

MAX_MESSAGES_PER_CHANNEL = 100
CHANNEL_TIMEOUT = 25
CHANNEL_DELAY = 0.4

XRAY_TEST_TIMEOUT = 12
XRAY_START_TIMEOUT = 10
MAX_CONSECUTIVE_FAILURES = 3

# Number of independent Xray tests allowed at the same time.
# User-selectable without an application-imposed upper limit.
# Actual limits depend on Windows, available RAM/CPU, ports and network.
DEFAULT_WORKERS = 12
NETWORK_RETRY_INTERVAL = 30
NETWORK_MAX_RETRIES = 3
MAX_BATCH_RETRIES = 3

TEST_HOST = "www.gstatic.com"
TEST_PATH = "/generate_204"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
    )
}

CONFIG_PATTERN = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s<>\"'`]+",
    re.IGNORECASE
)

for directory in (DATA, LOGS, TOOLS):
    directory.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOGS / "collector.log", encoding="utf-8")
    ],
    force=True
)

logger = logging.getLogger("V2RayPulseXRX")


# ==========================================================
# GENERAL HELPERS
# ==========================================================

def atomic_write(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8")
    os.replace(temp, path)


def clean_config(value):
    value = html.unescape(value.strip())
    value = value.rstrip(".,;!)]}،؛")
    return value


def protocol_of(config):
    if "://" not in config:
        return None

    protocol = config.split("://", 1)[0].lower()
    return protocol if protocol in PROTOCOLS else None


def config_hash(config):
    return hashlib.sha256(config.encode("utf-8")).hexdigest()


def read_configs(path):
    path = Path(path)

    if not path.exists():
        return set()

    result = set()

    for line in path.read_text(
        encoding="utf-8-sig",
        errors="replace"
    ).splitlines():

        value = clean_config(line)

        if protocol_of(value):
            result.add(value)

    return result


def write_config_files(all_configs, green_configs):
    all_configs = set(all_configs)
    green_configs = set(green_configs) & all_configs

    all_sorted = sorted(all_configs)
    green_sorted = sorted(green_configs)

    atomic_write(
        ALL_FILE,
        "\n".join(all_sorted) + ("\n" if all_sorted else "")
    )

    atomic_write(
        GREEN_FILE,
        "\n".join(green_sorted) + ("\n" if green_sorted else "")
    )

    for protocol in PROTOCOLS:
        all_items = sorted(
            x for x in all_configs if protocol_of(x) == protocol
        )

        green_items = sorted(
            x for x in green_configs if protocol_of(x) == protocol
        )

        atomic_write(
            ALL_PROTOCOL_FILES[protocol],
            "\n".join(all_items) + ("\n" if all_items else "")
        )

        atomic_write(
            GREEN_PROTOCOL_FILES[protocol],
            "\n".join(green_items) + ("\n" if green_items else "")
        )


def load_database():
    if not DATABASE_FILE.exists():
        return {"configs": {}}

    try:
        data = json.loads(
            DATABASE_FILE.read_text(encoding="utf-8-sig")
        )

        if not isinstance(data, dict):
            raise ValueError("Database root is invalid")

        if not isinstance(data.get("configs"), dict):
            data["configs"] = {}

        return data

    except Exception as error:
        logger.error("Database read error: %s", error)
        raise RuntimeError(
            "Database is damaged. Refusing to overwrite it."
        ) from error


def save_database(database):
    atomic_write(
        DATABASE_FILE,
        json.dumps(
            database,
            ensure_ascii=False,
            indent=2
        ) + "\n"
    )


# ==========================================================
# TELEGRAM CHANNEL COLLECTION
# ==========================================================

def load_channels():
    if not CHANNELS_FILE.exists():
        raise FileNotFoundError("channels.txt does not exist")

    channels = []

    for raw in CHANNELS_FILE.read_text(
        encoding="utf-8-sig"
    ).splitlines():

        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        line = line.replace("https://t.me/", "")
        line = line.replace("http://t.me/", "")
        line = line.replace("@", "")
        line = line.strip("/ ")

        if not line or "/" in line or "?" in line:
            logger.warning("Invalid channel entry ignored")
            continue

        if line not in channels:
            channels.append(line)

    return channels


def is_unavailable_channel(response, page_text):
    if response.status_code in (400, 401, 403, 404, 410):
        return True

    lowered = page_text.lower()

    unavailable_markers = (
        "if you have telegram, you can contact",
        "this channel is private",
        "channel_private",
        "username_not_occupied",
        "tgme_page_icon",
    )

    if (
        "tgme_page_extra" not in page_text
        and "tgme_widget_message" not in page_text
        and "tgme_channel_info" not in page_text
    ):
        if any(marker in lowered for marker in unavailable_markers):
            return True

    return False


def extract_page_messages(page_html):
    soup = BeautifulSoup(page_html, "html.parser")
    messages = soup.select("div.tgme_widget_message")

    results = []
    ids = []

    for message in messages:
        post_id = message.get("data-post", "")

        if post_id:
            try:
                ids.append(int(post_id.rsplit("/", 1)[1]))
            except Exception:
                pass

        text_node = message.select_one(
            ".tgme_widget_message_text"
        )

        if text_node:
            text = html.unescape(
                text_node.get_text(" ", strip=True)
            )

            results.extend(CONFIG_PATTERN.findall(text))

        for link in message.select("a[href]"):
            href = html.unescape(
                link.get("href", "").strip()
            )

            if protocol_of(href):
                results.append(href)

    return messages, ids, results


def fetch_channel(channel, session):
    """
    Returns:
        configs, status

    status:
        ok
        ignored
        error

    An empty channel is normal.
    Private/deleted channels are ignored.
    Network and unexpected processing errors are errors.
    """

    base_url = f"https://t.me/s/{channel}"
    collected = set()
    seen_post_ids = set()
    before = None
    message_total = 0
    page_count = 0

    try:
        while message_total < MAX_MESSAGES_PER_CHANNEL:
            page_count += 1

            if page_count > 12:
                break

            url = base_url

            if before:
                url += f"?before={before}"

            response = session.get(
                url,
                timeout=CHANNEL_TIMEOUT
            )

            if response.status_code in (400, 401, 403, 404, 410):
                logger.info(
                    "%s: unavailable/private channel ignored",
                    channel
                )
                return set(), "ignored"

            response.raise_for_status()

            page_html = response.text

            if is_unavailable_channel(response, page_html):
                logger.info(
                    "%s: unavailable channel ignored",
                    channel
                )
                return set(), "ignored"

            messages, ids, found = extract_page_messages(
                page_html
            )

            if not messages:
                if page_count == 1:
                    soup = BeautifulSoup(
                        page_html,
                        "html.parser"
                    )

                    if (
                        "tgme_channel_info" not in page_html
                        and "tgme_page_extra" not in page_html
                    ):
                        raise ValueError(
                            "Unexpected Telegram page structure"
                        )

                break

            new_ids = [
                item for item in ids
                if item not in seen_post_ids
            ]

            if not new_ids and page_count > 1:
                break

            seen_post_ids.update(ids)

            for raw in found:
                config = clean_config(raw)

                if protocol_of(config):
                    collected.add(config)

            message_total += len(new_ids) if new_ids else len(messages)

            if message_total >= MAX_MESSAGES_PER_CHANNEL:
                break

            if not ids:
                break

            oldest_id = min(ids)

            if before and oldest_id >= before:
                break

            before = oldest_id

            time.sleep(CHANNEL_DELAY)

        logger.info(
            "%s: %s messages inspected, %s configs found",
            channel,
            min(message_total, MAX_MESSAGES_PER_CHANNEL),
            len(collected)
        )

        return collected, "ok"

    except requests.RequestException as error:
        logger.error(
            "%s: network error: %s",
            channel,
            error
        )
        return set(), "error"

    except Exception as error:
        logger.error(
            "%s: processing error: %s",
            channel,
            error
        )
        return set(), "error"


def collect_configs():
    channels = load_channels()

    if not channels:
        logger.warning("No channels configured")
        return set(), 0, 0

    session = requests.Session()
    session.headers.update(HEADERS)

    collected = set()
    errors = 0
    ignored = 0

    logger.info(
        "Starting collection from %s channels",
        len(channels)
    )

    for channel in channels:
        configs, status = fetch_channel(
            channel,
            session
        )

        collected.update(configs)

        if status == "error":
            errors += 1
        elif status == "ignored":
            ignored += 1

    logger.info(
        "Collection finished: %s configs, %s errors, %s ignored channels",
        len(collected),
        errors,
        ignored
    )

    return collected, errors, ignored


# ==========================================================
# SHARE LINK PARSERS
# ==========================================================

def query_first(query, *keys, default=""):
    for key in keys:
        values = query.get(key)

        if values:
            return values[0]

    return default


def parse_vmess(config):
    raw = config.split("://", 1)[1].strip()
    raw = raw.split("#", 1)[0]
    raw += "=" * (-len(raw) % 4)

    try:
        decoded = base64.urlsafe_b64decode(raw)
        data = json.loads(decoded.decode("utf-8-sig"))
    except Exception as error:
        raise ValueError("Invalid VMess base64 JSON") from error

    address = data.get("add")
    port = int(data.get("port", 0))
    user_id = data.get("id")

    if not address or not port or not user_id:
        raise ValueError("VMess missing address, port or UUID")

    network = str(data.get("net", "tcp")).lower()
    security = str(data.get("tls", "")).lower()

    stream = {
        "network": network,
        "security": "tls" if security in ("tls", "true") else "none"
    }

    if network == "ws":
        stream["wsSettings"] = {
            "path": data.get("path") or "/",
            "headers": {
                "Host": data.get("host", "")
            }
        }

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": data.get("path", ""),
            "multiMode": False
        }

    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": data.get("path") or "/",
            "host": data.get("host", "")
        }

    elif network not in ("tcp", "kcp", "http", "domainsocket"):
        raise ValueError(
            f"Unsupported VMess network: {network}"
        )

    if stream["security"] == "tls":
        tls = {}

        server_name = (
            data.get("sni")
            or data.get("host")
            or address
        )

        tls["serverName"] = server_name

        if data.get("alpn"):
            tls["alpn"] = (
                data["alpn"].split(",")
                if isinstance(data["alpn"], str)
                else data["alpn"]
            )

        stream["tlsSettings"] = tls

    outbound = {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": user_id,
                    "alterId": int(data.get("aid", 0)),
                    "security": data.get("scy") or "auto"
                }]
            }]
        },
        "streamSettings": stream
    }

    return outbound


def parse_vless(config):
    parsed = urlsplit(config)
    query = parse_qs(parsed.query)

    address = parsed.hostname
    port = parsed.port
    user_id = unquote(parsed.username or "")

    if not address or not port or not user_id:
        raise ValueError("VLESS missing address, port or UUID")

    network = query_first(
        query, "type", default="tcp"
    ).lower()

    security = query_first(
        query, "security", default="none"
    ).lower()

    flow = query_first(query, "flow")

    user = {
        "id": user_id,
        "encryption": query_first(
            query, "encryption", default="none"
        )
    }

    if flow:
        user["flow"] = flow

    stream = {
        "network": network,
        "security": security
    }

    if network == "ws":
        stream["wsSettings"] = {
            "path": query_first(query, "path", default="/"),
            "headers": {
                "Host": query_first(query, "host")
            }
        }

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": query_first(
                query, "serviceName", "path"
            ),
            "multiMode": (
                query_first(query, "mode") == "multi"
            )
        }

    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": query_first(query, "path", default="/"),
            "host": query_first(query, "host")
        }

    elif network not in ("tcp", "http", "kcp", "domainsocket"):
        raise ValueError(
            f"Unsupported VLESS network: {network}"
        )

    if security == "reality":
        public_key = query_first(
            query, "pbk", "publicKey"
        )

        if not public_key:
            raise ValueError("Reality public key missing")

        stream["realitySettings"] = {
            "show": False,
            "fingerprint": query_first(
                query, "fp", default="chrome"
            ),
            "serverName": query_first(
                query, "sni", default=address
            ),
            "publicKey": public_key,
            "shortId": query_first(query, "sid"),
            "spiderX": query_first(
                query, "spx", default="/"
            )
        }

    elif security == "tls":
        tls = {
            "serverName": query_first(
                query, "sni", default=address
            )
        }

        if query_first(query, "fp"):
            tls["fingerprint"] = query_first(
                query, "fp"
            )

        if query_first(query, "alpn"):
            tls["alpn"] = query_first(
                query, "alpn"
            ).split(",")

        if query_first(query, "allowInsecure") == "1":
            tls["allowInsecure"] = True

        stream["tlsSettings"] = tls

    elif security not in ("none", ""):
        raise ValueError(
            f"Unsupported VLESS security: {security}"
        )

    return {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [user]
            }]
        },
        "streamSettings": stream
    }


def parse_trojan(config):
    parsed = urlsplit(config)
    query = parse_qs(parsed.query)

    address = parsed.hostname
    port = parsed.port
    password = unquote(parsed.username or "")

    if not address or not port or not password:
        raise ValueError(
            "Trojan missing address, port or password"
        )

    network = query_first(
        query, "type", default="tcp"
    ).lower()

    security = query_first(
        query, "security", default="tls"
    ).lower()

    stream = {
        "network": network,
        "security": security
    }

    if network == "ws":
        stream["wsSettings"] = {
            "path": query_first(query, "path", default="/"),
            "headers": {
                "Host": query_first(query, "host")
            }
        }

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": query_first(
                query, "serviceName", "path"
            ),
            "multiMode": (
                query_first(query, "mode") == "multi"
            )
        }

    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": query_first(query, "path", default="/"),
            "host": query_first(query, "host")
        }

    elif network not in ("tcp", "kcp"):
        raise ValueError(
            f"Unsupported Trojan network: {network}"
        )

    if security == "tls":
        tls = {
            "serverName": query_first(
                query, "sni", default=address
            )
        }

        if query_first(query, "fp"):
            tls["fingerprint"] = query_first(
                query, "fp"
            )

        if query_first(query, "alpn"):
            tls["alpn"] = query_first(
                query, "alpn"
            ).split(",")

        if (
            query_first(query, "allowInsecure") == "1"
            or query_first(query, "insecure") == "1"
        ):
            tls["allowInsecure"] = True

        stream["tlsSettings"] = tls

    elif security not in ("none", ""):
        raise ValueError(
            f"Unsupported Trojan security: {security}"
        )

    return {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "password": password
            }]
        },
        "streamSettings": stream
    }


def decode_ss_userinfo(userinfo):
    candidates = [userinfo]

    try:
        decoded = base64.urlsafe_b64decode(
            userinfo + "=" * (-len(userinfo) % 4)
        ).decode("utf-8")

        candidates.append(decoded)
    except Exception:
        pass

    for candidate in candidates:
        if ":" in candidate:
            method, password = candidate.split(":", 1)

            if method and password:
                return unquote(method), unquote(password)

    raise ValueError("Invalid Shadowsocks credentials")



def parse_ss(config):
    parsed = urlsplit(config.strip())
    query = parse_qs(parsed.query)

    raw = config.strip().split("://", 1)[1]
    raw = raw.split("#", 1)[0]
    raw = raw.split("?", 1)[0]

    def decode_base64(value):
        value = value.strip()
        value += "=" * (-len(value) % 4)
        return base64.b64decode(
            value,
            altchars=b"-_",
            validate=True
        ).decode("utf-8")

    method = None
    password = None
    address = None
    port = None

    # Format: ss://method:password@host:port
    # or: ss://base64(method:password)@host:port
    if "@" in raw:
        userinfo, endpoint = raw.rsplit("@", 1)

        try:
            decoded_userinfo = decode_base64(userinfo)
            if ":" in decoded_userinfo:
                userinfo = decoded_userinfo
        except Exception:
            pass

        method, password = userinfo.split(":", 1)

        host_port = urlsplit("//" + endpoint)
        address = host_port.hostname
        port = host_port.port

    else:
        # Legacy format: base64(method:password@host:port)
        decoded = decode_base64(raw)

        if "@" not in decoded:
            raise ValueError("Invalid Shadowsocks URI")

        userinfo, endpoint = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)

        host_port = urlsplit("//" + endpoint)
        address = host_port.hostname
        port = host_port.port

    if not method or not password:
        raise ValueError("Invalid Shadowsocks method or password")

    if not address or not port:
        raise ValueError("Shadowsocks missing address or port")

    plugin = query_first(query, "plugin")

    if plugin:
        raise ValueError(
            "Shadowsocks plugin mode is not supported yet"
        )

    return {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": address,
                "port": port,
                "method": method,
                "password": password
            }]
        }
    }

def convert_config(config):
    protocol = protocol_of(config)

    if protocol == "vless":
        return parse_vless(config)

    if protocol == "vmess":
        return parse_vmess(config)

    if protocol == "trojan":
        return parse_trojan(config)

    if protocol == "ss":
        return parse_ss(config)

    raise ValueError("Unknown protocol")


# A connection identity is derived from the outbound Xray would actually use.
# This intentionally ignores display names/fragments, while retaining UUIDs,
# passwords, ports, transport, TLS/Reality and other parsed connection fields.
def config_identity(config):
    protocol = protocol_of(config)
    try:
        outbound = convert_config(config)
        canonical = json.dumps(
            outbound, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")
        )
        return ("parsed", protocol, canonical)
    except Exception:
        # Unsupported/invalid configs are NOT fuzzy-matched. Only byte-level
        # duplicates (after the normal line cleanup) are considered duplicates.
        return ("raw", protocol, clean_config(config))


def _record_quality(record):
    if not isinstance(record, dict):
        return (0, 0, 0, 0)
    return (
        int(record.get("last_success", 0) or 0),
        -int(record.get("failure_count", 0) or 0),
        int(record.get("last_test", 0) or 0),
        int(record.get("last_seen", 0) or 0),
    )


def deduplicate_all_configs():
    """Safely deduplicate All/Green using parsed Xray connection identity."""
    import shutil

    all_configs = read_configs(ALL_FILE)
    green_original = read_configs(GREEN_FILE)
    database = load_database()
    records = database["configs"]

    if not all_configs:
        logger.warning("All list is empty; nothing to deduplicate.")
        return 0, 0, 0

    # Group configs by effective connection identity. Invalid/unsupported
    # entries only collapse when their cleaned text is exactly identical.
    groups = {}
    for config in sorted(all_configs):
        groups.setdefault(config_identity(config), []).append(config)

    # Select the representative with the strongest known history; prefer an
    # existing Green entry, then latest success, fewer failures and recency.
    survivor_by_identity = {}
    old_to_survivor = {}
    for identity, members in groups.items():
        def rank(config):
            return (
                1 if config in green_original else 0,
                *_record_quality(records.get(config_hash(config))),
                config,
            )
        survivor = max(members, key=rank)
        survivor_by_identity[identity] = survivor
        for member in members:
            old_to_survivor[member] = survivor

    deduped_all = set(survivor_by_identity.values())
    deduped_green = set()
    for config in green_original:
        survivor = survivor_by_identity.get(config_identity(config))
        if survivor is not None:
            deduped_green.add(survivor)

    removed = len(all_configs) - len(deduped_all)
    green_removed = len(green_original) - len(deduped_green)

    if removed == 0 and green_removed == 0:
        logger.info("Deduplication: no duplicate connections found.")
        # Still regenerate all ten files consistently from the authoritative
        # All and Green sets, but don't create a needless backup.
        write_config_files(deduped_all, deduped_green)
        return len(all_configs), 0, len(deduped_green)

    # Load/validate database was done before touching files. Back up every
    # authoritative output and database before the first write.
    backup_root = BASE / "backups"
    stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
    backup_dir = backup_root / f"dedupe_{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=False)

    targets = [ALL_FILE, GREEN_FILE, *ALL_PROTOCOL_FILES.values(),
               *GREEN_PROTOCOL_FILES.values(), DATABASE_FILE]
    for target in targets:
        if target.exists():
            shutil.copy2(target, backup_dir / target.name)

    # Collapse database records only for configs actually removed. Preserve
    # unrelated records and carry forward the best record if the survivor has
    # no history of its own.
    for identity, members in groups.items():
        survivor = survivor_by_identity[identity]
        survivor_hash = config_hash(survivor)
        member_records = [
            records.get(config_hash(member))
            for member in members
            if isinstance(records.get(config_hash(member)), dict)
        ]
        if survivor_hash not in records and member_records:
            best_record = max(member_records, key=_record_quality)
            records[survivor_hash] = copy.deepcopy(best_record)
        if survivor_hash in records and isinstance(records[survivor_hash], dict):
            records[survivor_hash]["protocol"] = protocol_of(survivor)
        for member in members:
            member_hash = config_hash(member)
            if member != survivor:
                records.pop(member_hash, None)

    database["dedupe_last_run"] = int(time.time())
    database["dedupe_last_summary"] = {
        "before": len(all_configs),
        "after": len(deduped_all),
        "removed": removed,
        "green_before": len(green_original),
        "green_after": len(deduped_green),
        "green_entries_collapsed": green_removed,
    }

    # Atomic writes; each file is replaced only after its complete content is ready.
    write_config_files(deduped_all, deduped_green)
    save_database(database)

    logger.info(
        "Deduplication complete: %s -> %s All configs; %s duplicate "
        "connections removed; Green %s -> %s. Backup: %s",
        len(all_configs), len(deduped_all), removed,
        len(green_original), len(deduped_green), backup_dir
    )
    return len(all_configs), removed, len(deduped_green)


# ==========================================================
# XRAY CORE
# ==========================================================

def locate_xray():
    candidates = []

    env_path = os.environ.get("XRAY_PATH")

    if env_path:
        candidates.append(Path(env_path))

    if os.name == "nt":
        candidates.extend([
            Path(r"C:\v2rayN-windows-64\bin\xray\xray.exe"),
            Path(r"C:\v2rayN-windows-64\bin\xray.exe"),
        ])

    candidates.extend([
        TOOLS / ("xray.exe" if os.name == "nt" else "xray"),
        BASE / ("xray.exe" if os.name == "nt" else "xray"),
    ])

    found = shutil.which("xray")

    if found:
        candidates.append(Path(found))

    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate

    return None



def download_xray():
    system = platform.system().lower()
    machine = platform.machine().lower()

    if system == "windows":
        asset_name = "Xray-windows-64.zip"
        executable_name = "xray.exe"

    elif system == "linux":
        if machine not in ("x86_64", "amd64"):
            raise RuntimeError(
                f"Unsupported Linux architecture: {machine}"
            )

        asset_name = "Xray-linux-64.zip"
        executable_name = "xray"

    else:
        raise RuntimeError(
            f"Automatic Xray download unsupported: {system}"
        )

    # Download the official latest release directly.
    # This avoids GitHub API rate limits.
    download_url = (
        "https://github.com/XTLS/Xray-core/"
        f"releases/latest/download/{asset_name}"
    )

    logger.info(
        "Downloading official Xray release directly: %s",
        asset_name
    )

    response = requests.get(
        download_url,
        timeout=180,
        allow_redirects=True
    )
    response.raise_for_status()

    archive = TOOLS / asset_name
    temporary_archive = TOOLS / (asset_name + ".part")

    try:
        temporary_archive.write_bytes(response.content)
        temporary_archive.replace(archive)

        target_dir = TOOLS / "xray_core"
        target_dir.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(archive) as zf:
            member = next(
                (
                    item for item in zf.namelist()
                    if Path(item).name == executable_name
                ),
                None
            )

            if not member:
                raise RuntimeError(
                    "Xray executable not found inside official archive"
                )

            target = target_dir / executable_name

            with zf.open(member) as source:
                target.write_bytes(source.read())

    finally:
        temporary_archive.unlink(missing_ok=True)
        archive.unlink(missing_ok=True)

    if os.name != "nt":
        target.chmod(0o755)

    logger.info(
        "Official Xray downloaded successfully: %s",
        response.url
    )

    return target



def get_xray():
    xray = locate_xray()

    if xray:
        return xray

    logger.info("Xray not found. Downloading official release.")
    return download_xray()


# ==========================================================
# REAL SOCKS5 CONNECTIVITY TEST
# ==========================================================

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def recv_exact(sock, count):
    data = b""

    while len(data) < count:
        chunk = sock.recv(count - len(data))

        if not chunk:
            raise ConnectionError("Unexpected SOCKS connection close")

        data += chunk

    return data


class InfrastructureError(RuntimeError):
    """Local Xray, SOCKS listener, or test-environment failure."""


class ConfigTestFailure(RuntimeError):
    """The proxy connection itself failed during a real connectivity test."""


class ConfigValidationError(ValueError):
    """Xray rejected this specific generated outbound configuration."""


def socks5_connect(port, host, remote_port, timeout):
    # Failure to connect to this loopback port is a local Xray startup issue.
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)

    try:
        # SOCKS5, no authentication. Failure here means the local Xray
        # listener is not behaving as expected, not that the remote proxy is dead.
        sock.sendall(b"\x05\x01\x00")
        response = recv_exact(sock, 2)

        if response != b"\x05\x00":
            raise InfrastructureError(
                "Local Xray SOCKS5 authentication negotiation failed"
            )

        host_bytes = host.encode("idna")
        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + remote_port.to_bytes(2, "big")
        )
        sock.sendall(request)

        # From this point onward, a rejection/timeout is the remote
        # outbound failing to establish the requested connection.
        try:
            header = recv_exact(sock, 4)
        except (OSError, ConnectionError, TimeoutError) as error:
            raise ConfigTestFailure(
                f"Remote SOCKS CONNECT did not complete: {error}"
            ) from error

        if header[0] != 5:
            raise InfrastructureError("Invalid SOCKS5 response from local Xray")

        if header[1] != 0:
            raise ConfigTestFailure(
                f"Remote SOCKS CONNECT rejected: {header[1]}"
            )

        address_type = header[3]
        try:
            if address_type == 1:
                recv_exact(sock, 4)
            elif address_type == 3:
                length = recv_exact(sock, 1)[0]
                recv_exact(sock, length)
            elif address_type == 4:
                recv_exact(sock, 16)
            else:
                raise InfrastructureError("Invalid SOCKS5 address type")
            recv_exact(sock, 2)
        except InfrastructureError:
            raise
        except Exception as error:
            raise InfrastructureError(
                f"Malformed SOCKS5 reply from local Xray: {error}"
            ) from error

        return sock

    except Exception:
        sock.close()
        raise


def test_xray_connection(xray, outbound):
    try:
        port = free_port()
    except OSError as error:
        raise InfrastructureError(
            f"Could not allocate local test port: {error}"
        ) from error

    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": {"enabled": False}
        }],
        "outbounds": [outbound]
    }

    temp_file = None
    process = None
    sock = None
    tls_sock = None

    try:
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".json",
                encoding="utf-8",
                delete=False
            ) as temp:
                json.dump(config, temp, ensure_ascii=False)
                temp_file = temp.name
        except OSError as error:
            raise InfrastructureError(
                f"Could not create temporary Xray config: {error}"
            ) from error

        # A rejected generated outbound is a format/configuration issue.
        try:
            check = subprocess.run(
                [str(xray), "run", "-test", "-c", temp_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                text=True
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise InfrastructureError(
                f"Could not validate Xray config: {error}"
            ) from error

        if check.returncode != 0:
            detail = ((check.stdout or "") + "\n" + (check.stderr or ""))[-1000:]
            raise ConfigValidationError(
                "Xray rejected this generated config: " + detail
            )

        creation_flags = (
            subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        )
        try:
            process = subprocess.Popen(
                [str(xray), "run", "-c", temp_file],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags
            )
        except OSError as error:
            raise InfrastructureError(
                f"Could not launch local Xray process: {error}"
            ) from error

        # Wait for the local SOCKS listener. A remote CONNECT rejection is
        # a config failure and must not be mistaken for startup failure.
        deadline = time.monotonic() + XRAY_START_TIMEOUT
        last_local_error = None

        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise InfrastructureError(
                    "Xray exited before its local SOCKS listener became ready"
                )
            try:
                sock = socks5_connect(
                    port, TEST_HOST, 443, XRAY_START_TIMEOUT
                )
                break
            except ConfigTestFailure:
                raise
            except InfrastructureError:
                raise
            except OSError as error:
                last_local_error = error
                time.sleep(0.2)

        if sock is None:
            raise InfrastructureError(
                "Local Xray SOCKS listener did not become ready"
                + (f": {last_local_error}" if last_local_error else "")
            )

        # Errors after a successful SOCKS CONNECT belong to the tested route.
        try:
            # The local SOCKS negotiation has its own startup timeout.
            # Give the remote TLS handshake and HTTP exchange the full test
            # timeout; do not accidentally inherit a 2-second local timeout.
            sock.settimeout(XRAY_TEST_TIMEOUT)
            context = ssl.create_default_context()
            tls_sock = context.wrap_socket(sock, server_hostname=TEST_HOST)
            tls_sock.settimeout(XRAY_TEST_TIMEOUT)
            sock = None

            request = (
                f"GET {TEST_PATH} HTTP/1.1\r\n"
                f"Host: {TEST_HOST}\r\n"
                "User-Agent: V2RayPulseXRX/1.3\r\n"
                "Connection: close\r\n\r\n"
            )
            tls_sock.sendall(request.encode("ascii"))

            response = b""
            while len(response) < 8192:
                chunk = tls_sock.recv(2048)
                if not chunk:
                    break
                response += chunk
                if b"\r\n\r\n" in response:
                    break

            first_line = response.split(b"\r\n", 1)[0].decode(
                "latin1", errors="replace"
            )
        except Exception as error:
            raise ConfigTestFailure(
                f"TLS/HTTP request through proxy failed: {error}"
            ) from error

        match = re.search(r"\s(\d{3})\s", first_line)
        if not match:
            raise ConfigTestFailure(
                "No valid HTTP response received through proxy"
            )

        status = int(match.group(1))
        if not (200 <= status < 400):
            raise InfrastructureError(
                f"Connectivity test endpoint returned HTTP {status}; "
                "aborting without counting this as a dead proxy"
            )

        return True, first_line

    finally:
        if tls_sock:
            try:
                tls_sock.close()
            except Exception:
                pass
        if sock:
            try:
                sock.close()
            except Exception:
                pass
        if process:
            try:
                process.terminate()
                process.wait(timeout=2)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        if temp_file:
            try:
                Path(temp_file).unlink(missing_ok=True)
            except Exception:
                pass


# ==========================================================
# GREEN TESTING AND FAILURE TRACKING
# ==========================================================

def preflight_test_environment():
    """
    Verify ordinary internet access independently of the proxy under test.
    Raises InfrastructureError when the PC cannot reach the test endpoint.
    """
    url = f"https://{TEST_HOST}{TEST_PATH}"
    try:
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=12,
            allow_redirects=True
        )
    except requests.RequestException as error:
        raise InfrastructureError(
            f"Preflight failed: this PC cannot reach {url}: {error}"
        ) from error

    if not (200 <= response.status_code < 400):
        raise InfrastructureError(
            f"Preflight endpoint returned HTTP {response.status_code}"
        )

    logger.info(
        "Network preflight passed: %s returned HTTP %s",
        TEST_HOST,
        response.status_code
    )


def wait_for_network():
    """
    Pause for 30 seconds between independent connectivity checks.
    Return only after ordinary internet access is restored; otherwise stop.
    """
    for attempt in range(1, NETWORK_MAX_RETRIES + 1):
        logger.warning(
            "Internet unavailable. Waiting %s seconds before retry %s/%s.",
            NETWORK_RETRY_INTERVAL, attempt, NETWORK_MAX_RETRIES
        )
        time.sleep(NETWORK_RETRY_INTERVAL)
        try:
            preflight_test_environment()
            logger.info("Internet connection restored. Resuming the current batch.")
            return
        except InfrastructureError as error:
            logger.warning("Network retry %s/%s failed: %s",
                           attempt, NETWORK_MAX_RETRIES, error)

    raise InfrastructureError(
        f"Internet did not return after {NETWORK_MAX_RETRIES} retries "
        f"of {NETWORK_RETRY_INTERVAL} seconds. Stopping safely; "
        "no database changes were committed."
    )


def preflight_with_retry():
    try:
        preflight_test_environment()
    except InfrastructureError as error:
        logger.warning("Initial network check failed: %s", error)
        wait_for_network()


def _test_one_config(xray, config):
    """
    Run one isolated config test. This function does not mutate the database;
    all database changes are performed by the main thread after results return.
    """
    protocol = protocol_of(config)

    try:
        outbound = convert_config(config)
    except Exception as error:
        return "unsupported", str(error)[:500]

    try:
        success, detail = test_xray_connection(xray, outbound)
        return ("success", detail) if success else ("failed", "No successful response")
    except ConfigValidationError as error:
        return "unsupported", str(error)[:500]
    except ConfigTestFailure as error:
        return "failed", str(error)[:500]
    except InfrastructureError:
        raise
    except Exception as error:
        raise InfrastructureError(
            f"Unexpected worker error for {protocol}: {error}"
        ) from error


def run_green(all_configs, workers=DEFAULT_WORKERS):
    if not all_configs:
        logger.warning("All list is empty. Green list will be empty.")
        return set(), set()

    if not isinstance(workers, int) or workers < 1:
        raise ValueError("workers must be a positive integer")

    xray = get_xray()

    try:
        version = subprocess.run(
            [str(xray), "version"],
            capture_output=True,
            text=True,
            timeout=10
        )
        if version.returncode != 0:
            raise InfrastructureError(
                "Xray version command failed: "
                + (version.stderr or version.stdout or "unknown error")[-300:]
            )
        version_text = (version.stdout or version.stderr or "").strip()
        version_line = version_text.splitlines()[0] if version_text else str(xray)
        logger.info("Using Xray: %s", version_line)
    except InfrastructureError:
        raise
    except Exception as error:
        raise InfrastructureError(
            f"Could not verify the Xray executable: {error}"
        ) from error

    # Check general internet/VPN access before any config is marked failed.
    preflight_with_retry()

    # Work on a copy. Commit database changes only after a complete run.
    # An infrastructure failure or Ctrl+C cannot leave partial counters behind.
    database = copy.deepcopy(load_database())
    records = database["configs"]

    # Preserve previously Green configs if this run cannot validate them.
    # They are retained, but NOT considered freshly tested.
    previous_green = read_configs(GREEN_FILE) & set(all_configs)

    green = set()
    remove = set()
    counts = Counter()
    consecutive_failures = 0
    ordered = sorted(all_configs)

    logger.info(
        "Starting parallel Xray tests for %s configs with %s workers",
        len(ordered), workers
    )

    def apply_result(index, config, status, detail):
        nonlocal consecutive_failures

        digest = config_hash(config)
        protocol = protocol_of(config)
        now = int(time.time())

        record = records.setdefault(
            digest,
            {
                "protocol": protocol,
                "failure_count": 0,
                "first_seen": now,
                "last_seen": now
            }
        )

        record["protocol"] = protocol
        record["last_seen"] = now
        record["last_test"] = now
        counts["tested"] += 1

        if status == "unsupported":
            record["last_error"] = detail
            record["test_status"] = "unsupported_or_invalid"
            counts["unsupported"] += 1

            if config in previous_green:
                green.add(config)
                logger.warning(
                    "[%s/%s] %s: kept in Green from previous run; "
                    "NOT revalidated this run (%s)",
                    index, len(ordered), protocol, detail[:120]
                )
            else:
                logger.warning(
                    "[%s/%s] %s: unsupported; retained in All, not Green (%s)",
                    index, len(ordered), protocol, detail[:120]
                )

            return

        if status == "failed":
            failures = int(record.get("failure_count", 0)) + 1
            record["failure_count"] = failures
            record["last_error"] = detail
            record["test_status"] = "failed"
            counts["failed"] += 1
            consecutive_failures += 1

            logger.warning(
                "[%s/%s] %s: FAILED (%s/%s): %s",
                index, len(ordered), protocol,
                failures, MAX_CONSECUTIVE_FAILURES, detail[:160]
            )

            if failures >= MAX_CONSECUTIVE_FAILURES:
                remove.add(config)
                counts["removed"] += 1

            return

        if status == "success":
            green.add(config)
            record["failure_count"] = 0
            record["last_success"] = now
            record["test_status"] = "green"
            record.pop("last_error", None)
            counts["success"] += 1
            consecutive_failures = 0

            logger.info(
                "[%s/%s] %s: GREEN (%s)",
                index, len(ordered), protocol, detail
            )

            return

        raise InfrastructureError(
            f"Unknown worker result status: {status}"
        )

    # Submit bounded batches rather than creating thousands of pending futures.
    # Results are held temporarily until the batch is complete. If many tests
    # fail and the PC's own internet is down, wait 30 seconds and rerun that
    # same batch so outage-related failures are not counted against configs.
    try:
        with ThreadPoolExecutor(
            max_workers=workers,
            thread_name_prefix="xray-test"
        ) as executor:
            for batch_start in range(0, len(ordered), workers):
                batch = ordered[batch_start:batch_start + workers]
                batch_results = None

                for batch_attempt in range(MAX_BATCH_RETRIES + 1):
                    future_map = {
                        executor.submit(_test_one_config, xray, config):
                        (batch_start + offset + 1, config)
                        for offset, config in enumerate(batch)
                    }
                    current_results = []

                    for future in as_completed(future_map):
                        index, config = future_map[future]
                        try:
                            status, detail = future.result()
                        except InfrastructureError:
                            for pending in future_map:
                                pending.cancel()
                            raise
                        except Exception as error:
                            for pending in future_map:
                                pending.cancel()
                            raise InfrastructureError(
                                f"Worker failed unexpectedly at item "
                                f"{index}/{len(ordered)}: {error}"
                            ) from error

                        current_results.append((index, config, status, detail))

                    failed_in_batch = sum(
                        1 for _, _, status, _ in current_results
                        if status == "failed"
                    )
                    failure_threshold = max(3, (len(batch) + 1) // 2)

                    if failed_in_batch >= failure_threshold:
                        try:
                            preflight_test_environment()
                        except InfrastructureError as network_error:
                            logger.warning(
                                "Batch %s-%s had %s failed tests and internet "
                                "check failed: %s",
                                batch_start + 1,
                                batch_start + len(batch),
                                failed_in_batch,
                                network_error
                            )
                            if batch_attempt >= MAX_BATCH_RETRIES:
                                raise InfrastructureError(
                                    "Network remained unstable after retrying "
                                    "the current batch. No database changes "
                                    "were committed."
                                ) from network_error
                            wait_for_network()
                            logger.info(
                                "Retrying batch %s-%s after internet recovery "
                                "(attempt %s/%s).",
                                batch_start + 1,
                                batch_start + len(batch),
                                batch_attempt + 1,
                                MAX_BATCH_RETRIES
                            )
                            continue

                    batch_results = current_results
                    break

                if batch_results is None:
                    raise InfrastructureError(
                        "Could not complete the current test batch safely."
                    )

                # Only now are results applied to the staged database.
                for index, config, status, detail in batch_results:
                    apply_result(index, config, status, detail)

                    # Circuit breaker: a near-total failure in the opening
                    # sample remains a safety stop when the PC's own internet
                    # is reachable. It prevents mass false removal.
                    if (
                        counts["tested"] >= 50
                        and counts["failed"] >= 49
                        and counts["success"] <= 1
                    ):
                        raise InfrastructureError(
                            "Safety stop: at least 49 of the first 50 completed "
                            "tests failed while the PC's internet check passed. "
                            "No failure counters were saved. This points to "
                            "proxy failures or excessive worker load, not a "
                            "confirmed internet outage."
                        )

    except KeyboardInterrupt:
        logger.warning(
            "Interrupted. Staged database changes were discarded; "
            "no failure counters were committed."
        )
        raise

    all_after = set(all_configs) - remove

    for config in remove:
        records.pop(config_hash(config), None)

    database["last_run"] = int(time.time())
    database["last_summary"] = dict(counts)

    # Single commit after a complete, non-aborted run.
    save_database(database)

    logger.info(
        "Green test finished: %s tested, %s green, %s failed, "
        "%s unsupported, %s removed",
        counts["tested"], counts["success"], counts["failed"],
        counts["unsupported"], counts["removed"]
    )

    return green, all_after


# ==========================================================
# MAIN
# ==========================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "V2RayPulseXRX: full pipeline = collect -> deduplicate -> "
            "Xray test -> write Green. Use mode 'all' (default)."
        )
    )

    parser.add_argument(
        "mode",
        choices=("all", "collect", "green", "preflight", "dedupe"),
        nargs="?",
        default="all"
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=int(os.environ.get("V2RAYPULSEXRX_WORKERS", DEFAULT_WORKERS)),
        help=f"Concurrent Xray tests (any positive integer; default: "
             f"{DEFAULT_WORKERS}, or V2RAYPULSEXRX_WORKERS)"
    )

    args = parser.parse_args()

    if args.workers < 1:
        parser.error("--workers must be a positive integer")
    if args.workers > 64:
        logger.warning(
            "You selected %s workers. There is no application cap, but this "
            "may exhaust CPU, RAM, sockets or local ports and cause timeouts.",
            args.workers
        )

    print("\n======================================")
    print(f"       V2RayPulseXRX v{APP_VERSION}")
    print("======================================\n")

    if args.mode == "preflight":
        xray = get_xray()
        try:
            version = subprocess.run(
                [str(xray), "version"],
                capture_output=True,
                text=True,
                timeout=10
            )
        except Exception as error:
            raise InfrastructureError(
                f"Could not execute Xray: {error}"
            ) from error

        if version.returncode != 0:
            raise InfrastructureError(
                "Xray version check failed: "
                + (version.stderr or version.stdout or "unknown error")[-300:]
            )

        version_text = (version.stdout or version.stderr or "").strip()
        print("Xray:", version_text.splitlines()[0] if version_text else xray)

        preflight_test_environment()
        print("\nPreflight passed. No configs were tested and no failure counters changed.")
        return 0

    if args.mode == "dedupe":
        before, removed, green_after = deduplicate_all_configs()
        after = before - removed
        print("\n========== DEDUPLICATION RESULT ==========")
        print("All configs before:", before)
        print("Duplicate connections removed:", removed)
        print("All configs after:", after)
        print("Green configs after:", green_after)
        print("Backup folder:", BASE / "backups")
        print("\nDeduplication completed. No Xray tests were run.")
        return 0

    all_configs = read_configs(ALL_FILE)

    if args.mode in ("all", "collect"):
        new_configs, channel_errors, ignored = collect_configs()

        before = len(all_configs)
        all_configs.update(new_configs)

        logger.info(
            "All list: %s existing, %s newly collected, %s total",
            before,
            len(all_configs) - before,
            len(all_configs)
        )

        # A failed channel must never delete old configs.
        # Successful channel results are merged into All.
        write_config_files(all_configs, read_configs(GREEN_FILE))

        if channel_errors:
            logger.warning(
                "%s channel(s) had real errors. Existing configs preserved.",
                channel_errors
            )

        if ignored:
            logger.info(
                "%s private/deleted channels ignored.",
                ignored
            )

        if args.mode == "collect":
            print("\nCollection completed.")
            print("All configs:", len(all_configs))
            return 0

        # Full pipeline mode: collection -> connection-aware deduplication -> Xray tests.
        logger.info("========== STAGE 2/4: DEDUPLICATION ==========")
        dedupe_before, dedupe_removed, dedupe_green = deduplicate_all_configs()
        all_configs = read_configs(ALL_FILE)
        logger.info(
            "Deduplication stage complete: %s before, %s duplicate connections removed, %s remaining",
            dedupe_before, dedupe_removed, len(all_configs)
        )

    if args.mode in ("all", "green"):
        if args.mode == "green":
            all_configs = read_configs(ALL_FILE)

        logger.info("========== STAGE 3/4: XRAY CONNECTION TESTS ==========")
        green, all_after = run_green(all_configs, workers=args.workers)

        logger.info("========== STAGE 4/4: WRITING GREEN OUTPUTS ==========")
        write_config_files(all_after, green)

        print("\n========== FINAL RESULT ==========")
        print("All configs:", len(all_after))
        print("Green configs:", len(green))
        print("Removed after 3 consecutive failures:", len(all_configs - all_after))

        for protocol in PROTOCOLS:
            print(
                f"{protocol.upper():12}: "
                f"{sum(1 for x in green if protocol_of(x) == protocol)} Green"
            )

        print("\nAll file:", ALL_FILE)
        print("Green file:", GREEN_FILE)

    print("\nOperation completed.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nOperation interrupted.")
        sys.exit(130)
    except Exception as error:
        logger.exception("Fatal error: %s", error)
        print("\nFatal error:", error)
        sys.exit(1)
