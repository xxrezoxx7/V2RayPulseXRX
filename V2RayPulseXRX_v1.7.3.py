#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V2RayPulseXRX 1.7.3 - collector, safe dedupe and real multi-engine connectivity tester."""

import argparse, base64, copy, hashlib, html, json, logging, os, platform, re
import shutil, socket, ssl, subprocess, sys, tempfile, time, zipfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from bs4 import BeautifulSoup

APP_VERSION = "1.7.3"
BASE = Path(__file__).resolve().parent
DATA, LOGS, TOOLS = BASE / "data", BASE / "logs", BASE / "tools"
CHANNELS_FILE, DATABASE_FILE = BASE / "channels.txt", BASE / "database.json"
ALL_FILE, GREEN_FILE = DATA / "all_configs.txt", DATA / "all_configs_green.txt"
# Keep known protocol output files stable; the collector/database accept any URI scheme.
PROTOCOLS = ("vless", "vmess", "trojan", "ss")
KNOWN_SCHEMES = {"vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hy", "hysteria2", "hy2", "tuic", "wireguard", "wg", "socks", "socks5", "http", "https", "anytls", "shadowtls", "ssh", "naive", "snell", "mieru", "juicity", "brook", "trojan-go", "v2ray"}
ALL_PROTOCOL_FILES = {"vless": DATA/"all_vless.txt", "vmess": DATA/"all_vmess.txt", "trojan": DATA/"all_trojan.txt", "ss": DATA/"all_shadowsocks.txt"}
GREEN_PROTOCOL_FILES = {"vless": DATA/"green_vless.txt", "vmess": DATA/"green_vmess.txt", "trojan": DATA/"green_trojan.txt", "ss": DATA/"green_shadowsocks.txt"}
MAX_MESSAGES_PER_CHANNEL, CHANNEL_TIMEOUT, CHANNEL_DELAY = 100, 25, 0.35
XRAY_TEST_TIMEOUT, XRAY_START_TIMEOUT = 12, 12
MAX_CONSECUTIVE_FAILURES = 3
DEFAULT_WORKERS = 4
NETWORK_RETRY_INTERVAL, NETWORK_MAX_RETRIES = 30, 3
TEST_HOST, TEST_PATH = "www.gstatic.com", "/generate_204"
HEADERS = {"User-Agent": "Mozilla/5.0 V2RayPulseXRX/1.7.3"}
CONFIG_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{1,30}://[^\s<>\"'`]+", re.I)

for d in (DATA, LOGS, TOOLS): d.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s", handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler(LOGS/"collector.log", encoding="utf-8")], force=True)
log = logging.getLogger("V2RayPulseXRX")


def atomic_write(path, content):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def clean_config(s):
    return html.unescape(str(s).strip()).rstrip(".,;!)]}،؛")


def protocol_of(s):
    if "://" not in s: return None
    p = s.split("://", 1)[0].lower()
    # HTTP(S) links are common in Telegram posts; treat them as proxy links only
    # when they carry proxy-style credentials or an explicit port.
    if p in ("http", "https"):
        try:
            u=urlsplit(s)
            if u.username is None and u.port is None: return None
        except ValueError:
            return None
    return p if re.fullmatch(r"[a-z][a-z0-9+.-]{1,30}",p) else None


def config_hash(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()


def read_configs(path):
    p = Path(path)
    if not p.exists(): return set()
    out = set()
    for line in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        x = clean_config(line)
        if protocol_of(x): out.add(x)
    return out


def write_config_files(all_configs, green_configs):
    all_configs = set(all_configs); green_configs = set(green_configs) & all_configs
    for path, values in ((ALL_FILE, all_configs), (GREEN_FILE, green_configs)):
        vals = sorted(values); atomic_write(path, "\n".join(vals) + ("\n" if vals else ""))
    for p in PROTOCOLS:
        for mapping, source in ((ALL_PROTOCOL_FILES, all_configs), (GREEN_PROTOCOL_FILES, green_configs)):
            vals = sorted(x for x in source if protocol_of(x) == p)
            atomic_write(mapping[p], "\n".join(vals) + ("\n" if vals else ""))


def load_database():
    if not DATABASE_FILE.exists(): return {"configs": {}}
    try:
        d = json.loads(DATABASE_FILE.read_text(encoding="utf-8-sig"))
        if not isinstance(d, dict): raise ValueError("database root is not an object")
        if not isinstance(d.get("configs"), dict): d["configs"] = {}
        return d
    except Exception as e:
        raise RuntimeError(f"Database is unreadable; refusing to overwrite it: {e}") from e


def save_database(db): atomic_write(DATABASE_FILE, json.dumps(db, ensure_ascii=False, indent=2) + "\n")

# ---------------- Telegram collection ----------------
def load_channels():
    if not CHANNELS_FILE.exists(): raise FileNotFoundError("channels.txt does not exist")
    result=[]
    for raw in CHANNELS_FILE.read_text(encoding="utf-8-sig").splitlines():
        s=raw.strip()
        if not s or s.startswith("#"): continue
        s=re.sub(r"^https?://t\.me/", "", s, flags=re.I).lstrip("@").strip("/ ")
        if not s or "/" in s or "?" in s: log.warning("Invalid channel entry ignored: %s", raw); continue
        if s not in result: result.append(s)
    return result


def fetch_channel(channel, session):
    found=set(); before=None; count=0; seen=set()
    try:
        for _ in range(12):
            url=f"https://t.me/s/{channel}" + (f"?before={before}" if before else "")
            r=session.get(url, timeout=CHANNEL_TIMEOUT)
            if r.status_code in (400,401,403,404,410): return set(), "ignored"
            r.raise_for_status(); soup=BeautifulSoup(r.text, "html.parser")
            messages=soup.select("div.tgme_widget_message")
            if not messages: break
            ids=[]
            for m in messages:
                post=m.get("data-post", "")
                if post:
                    try: ids.append(int(post.rsplit("/",1)[1]))
                    except Exception: pass
                node=m.select_one(".tgme_widget_message_text")
                if node:
                    text=html.unescape(node.get_text(" ", strip=True))
                    found.update(clean_config(x) for x in CONFIG_PATTERN.findall(text))
                for a in m.select("a[href]"):
                    h=html.unescape(a.get("href", "").strip())
                    if protocol_of(h): found.add(clean_config(h))
            new=[i for i in ids if i not in seen]
            if not new and count: break
            seen.update(ids); count += len(new) if new else len(messages)
            if count >= MAX_MESSAGES_PER_CHANNEL or not ids: break
            oldest=min(ids)
            if before and oldest >= before: break
            before=oldest; time.sleep(CHANNEL_DELAY)
        return {x for x in found if protocol_of(x)}, "ok"
    except requests.RequestException as e:
        log.error("%s: network error: %s", channel, e); return set(), "error"
    except Exception as e:
        log.error("%s: parser error: %s", channel, e); return set(), "error"


def collect_configs():
    channels=load_channels(); session=requests.Session(); session.headers.update(HEADERS)
    all_found=set(); errors=ignored=0
    log.info("Collecting from %d public Telegram channels", len(channels))
    for c in channels:
        items,status=fetch_channel(c,session); all_found.update(items)
        errors += status == "error"; ignored += status == "ignored"
    log.info("Collection: %d configs, %d errors, %d ignored channels",len(all_found),errors,ignored)
    return all_found,errors,ignored

# ---------------- Share-link parsers ----------------
def qfirst(q,*keys,default=""):
    for k in keys:
        if q.get(k): return q[k][0]
    return default


def decode_b64(s):
    s=unquote(s.strip()).replace("-","+").replace("_","/")
    s += "=" * (-len(s)%4)
    return base64.b64decode(s, validate=True).decode("utf-8-sig")


def parse_endpoint(s):
    u=urlsplit("//"+unquote(s))
    try: port=u.port
    except ValueError as e: raise ValueError("Invalid endpoint port") from e
    if not u.hostname or not port or not 1 <= port <= 65535: raise ValueError("Missing/invalid endpoint host or port")
    return u.hostname,port


def parse_ss(config):
    raw=config.strip()[5:]
    # Separate fragment/query before parsing credentials; preserve encoded delimiters.
    raw=raw.split("#",1)[0]
    raw, sep, query_text=raw.partition("?")
    query=parse_qs(query_text, keep_blank_values=True)
    if "plugin" in query: raise ValueError("Shadowsocks SIP003 plugin is not supported")
    if "@" in raw:
        userinfo,endpoint=raw.rsplit("@",1)
        userinfo=unquote(userinfo)
        if ":" not in userinfo:
            userinfo=decode_b64(userinfo)
        if ":" not in userinfo: raise ValueError("SS credentials do not contain method:password")
        method,password=userinfo.split(":",1)
    else:
        decoded=decode_b64(raw)
        if "@" not in decoded: raise ValueError("Invalid legacy Shadowsocks URI")
        credentials,endpoint=decoded.rsplit("@",1)
        if ":" not in credentials: raise ValueError("Invalid SS method/password")
        method,password=credentials.split(":",1)
    method,password=unquote(method),unquote(password)
    if not method or not password: raise ValueError("Empty Shadowsocks method or password")
    address,port=parse_endpoint(endpoint)
    return {"protocol":"shadowsocks","settings":{"servers":[{"address":address,"port":port,"method":method,"password":password}]}}


def parse_vmess(config):
    raw=config.split("://",1)[1].split("#",1)[0]
    d=json.loads(decode_b64(raw))
    address=d.get("add"); uid=d.get("id")
    try: port=int(d.get("port",0))
    except Exception: port=0
    if not address or not uid or not 1<=port<=65535: raise ValueError("VMess missing/invalid address, port or UUID")
    net=str(d.get("net") or "tcp").lower(); tls=str(d.get("tls") or "").lower()
    if net not in ("tcp","ws","grpc","httpupgrade"): raise ValueError(f"Unsupported VMess transport: {net}")
    if tls not in ("","none","false","tls"): raise ValueError(f"Unsupported VMess security: {tls}")
    stream={"network":net,"security":"tls" if tls=="tls" else "none"}
    if net=="ws": stream["wsSettings"]={"path":d.get("path") or "/","headers":{"Host":d.get("host","")}}
    elif net=="grpc": stream["grpcSettings"]={"serviceName":d.get("path","")}
    elif net=="httpupgrade": stream["httpupgradeSettings"]={"path":d.get("path") or "/","host":d.get("host","")}
    if tls=="tls":
        t={"serverName":d.get("sni") or d.get("host") or address}
        if d.get("alpn"): t["alpn"]=d["alpn"].split(",") if isinstance(d["alpn"],str) else d["alpn"]
        stream["tlsSettings"]=t
    return {"protocol":"vmess","settings":{"vnext":[{"address":address,"port":port,"users":[{"id":uid,"alterId":int(d.get("aid",0)),"security":d.get("scy") or "auto"}]}]},"streamSettings":stream}


def parse_vless(config):
    u=urlsplit(config); q=parse_qs(u.query,keep_blank_values=True)
    try: port=u.port
    except ValueError as e: raise ValueError("Invalid VLESS port") from e
    address=u.hostname; uid=unquote(u.username or "")
    if not address or not port or not uid: raise ValueError("VLESS missing address, port or UUID")
    net=qfirst(q,"type",default="tcp").lower(); sec=qfirst(q,"security",default="none").lower()
    if net not in ("tcp","ws","grpc","httpupgrade","xhttp"): raise ValueError(f"Unsupported VLESS transport: {net}")
    stream={"network":net,"security":sec}; user={"id":uid,"encryption":qfirst(q,"encryption",default="none")}
    flow=qfirst(q,"flow")
    if flow: user["flow"]=flow
    if net=="ws": stream["wsSettings"]={"path":qfirst(q,"path",default="/"),"headers":{"Host":qfirst(q,"host")}}
    elif net=="grpc": stream["grpcSettings"]={"serviceName":qfirst(q,"serviceName","path"),"multiMode":qfirst(q,"mode")=="multi"}
    elif net=="httpupgrade": stream["httpupgradeSettings"]={"path":qfirst(q,"path",default="/"),"host":qfirst(q,"host")}
    elif net=="xhttp": stream["xhttpSettings"]={"path":qfirst(q,"path",default="/"),"host":qfirst(q,"host")}
    if sec=="reality":
        key=qfirst(q,"pbk","publicKey")
        if not key: raise ValueError("Reality public key (pbk) missing")
        stream["realitySettings"]={"show":False,"fingerprint":qfirst(q,"fp",default="chrome"),"serverName":qfirst(q,"sni",default=address),"password":key,"shortId":qfirst(q,"sid"),"spiderX":qfirst(q,"spx",default="/")}
    elif sec=="tls":
        t={"serverName":qfirst(q,"sni",default=address)}
        if qfirst(q,"fp"): t["fingerprint"]=qfirst(q,"fp")
        if qfirst(q,"alpn"): t["alpn"]=qfirst(q,"alpn").split(",")
        if qfirst(q,"allowInsecure").lower() in ("1","true","yes"): t["allowInsecure"]=True
        stream["tlsSettings"]=t
    elif sec not in ("none",""): raise ValueError(f"Unsupported VLESS security: {sec}")
    return {"protocol":"vless","settings":{"vnext":[{"address":address,"port":port,"users":[user]}]},"streamSettings":stream}


def parse_trojan(config):
    u=urlsplit(config); q=parse_qs(u.query,keep_blank_values=True)
    try: port=u.port
    except ValueError as e: raise ValueError("Invalid Trojan port") from e
    address=u.hostname; password=unquote(u.username or "")
    if not address or not port or not password: raise ValueError("Trojan missing address, port or password")
    net=qfirst(q,"type",default="tcp").lower(); sec=qfirst(q,"security",default="tls").lower()
    if net not in ("tcp","ws","grpc","httpupgrade","xhttp"): raise ValueError(f"Unsupported Trojan transport: {net}")
    stream={"network":net,"security":sec}
    if net=="ws": stream["wsSettings"]={"path":qfirst(q,"path",default="/"),"headers":{"Host":qfirst(q,"host")}}
    elif net=="grpc": stream["grpcSettings"]={"serviceName":qfirst(q,"serviceName","path"),"multiMode":qfirst(q,"mode")=="multi"}
    elif net=="httpupgrade": stream["httpupgradeSettings"]={"path":qfirst(q,"path",default="/"),"host":qfirst(q,"host")}
    elif net=="xhttp": stream["xhttpSettings"]={"path":qfirst(q,"path",default="/"),"host":qfirst(q,"host")}
    if sec=="tls":
        t={"serverName":qfirst(q,"sni",default=address)}
        if qfirst(q,"fp"): t["fingerprint"]=qfirst(q,"fp")
        if qfirst(q,"alpn"): t["alpn"]=qfirst(q,"alpn").split(",")
        if qfirst(q,"allowInsecure","insecure").lower() in ("1","true","yes"): t["allowInsecure"]=True
        stream["tlsSettings"]=t
    elif sec not in ("none",""): raise ValueError(f"Unsupported Trojan security: {sec}")
    return {"protocol":"trojan","settings":{"servers":[{"address":address,"port":port,"password":password}]},"streamSettings":stream}


def convert_config(c):
    p=protocol_of(c)
    return {"vless":parse_vless,"vmess":parse_vmess,"trojan":parse_trojan,"ss":parse_ss}[p](c) if p else (_ for _ in ()).throw(ValueError("Unknown protocol"))



# ---------------- sing-box fallback engine ----------------
class EngineUnsupported(ValueError):
    pass

SINGBOX_VERSION = "1.14.11"


def locate_singbox():
    candidates=[]
    if os.getenv("SINGBOX_PATH"): candidates.append(Path(os.environ["SINGBOX_PATH"]))
    candidates += [TOOLS/"sing-box.exe", TOOLS/"sing-box", BASE/"sing-box.exe", BASE/"sing-box"]
    found=shutil.which("sing-box")
    if found: candidates.append(Path(found))
    return next((p for p in candidates if p.is_file()),None)


def get_singbox():
    found=locate_singbox()
    if found: return found
    system=platform.system().lower(); machine=platform.machine().lower()
    if machine not in ("x86_64","amd64"):
        raise InfrastructureError(f"Automatic sing-box download unsupported on {system}/{machine}")
    if system=="linux": archive_name=f"sing-box-{SINGBOX_VERSION}-linux-amd64.tar.gz"; exe="sing-box"
    elif system=="windows": archive_name=f"sing-box-{SINGBOX_VERSION}-windows-amd64.zip"; exe="sing-box.exe"
    else: raise InfrastructureError(f"Automatic sing-box download unsupported on {system}/{machine}")
    url=f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/{archive_name}"
    log.info("Downloading official sing-box %s",SINGBOX_VERSION)
    try:
        r=requests.get(url,timeout=240); r.raise_for_status()
        archive=TOOLS/archive_name; archive.write_bytes(r.content)
        target_dir=TOOLS/"sing_box"; target_dir.mkdir(exist_ok=True)
        if system=="windows":
            with zipfile.ZipFile(archive) as z:
                member=next((n for n in z.namelist() if Path(n).name==exe),None)
                if not member: raise InfrastructureError("sing-box executable missing from release archive")
                target=target_dir/exe
                with z.open(member) as f: target.write_bytes(f.read())
        else:
            import tarfile
            with tarfile.open(archive,"r:gz") as t:
                member=next((m for m in t.getmembers() if Path(m.name).name==exe and m.isfile()),None)
                if not member: raise InfrastructureError("sing-box executable missing from release archive")
                source=t.extractfile(member)
                if source is None: raise InfrastructureError("Cannot extract sing-box executable")
                target=target_dir/exe; target.write_bytes(source.read())
        archive.unlink(missing_ok=True)
        if os.name!="nt": target.chmod(0o755)
        return target
    except InfrastructureError: raise
    except Exception as e: raise InfrastructureError(f"Cannot download/install sing-box: {e}") from e


def _url_parts(config):
    u=urlsplit(config); q=parse_qs(u.query,keep_blank_values=True)
    try: port=u.port
    except ValueError as e: raise EngineUnsupported("Invalid server port") from e
    if not u.hostname or not port: raise EngineUnsupported("Missing server host/port")
    return u,q,u.hostname,port


def _tls(q, host, default=True):
    enabled=qfirst(q,"security",default="tls" if default else "none").lower() not in ("none","false","0","")
    if not enabled: return {"enabled":False}
    t={"enabled":True,"server_name":qfirst(q,"sni","peer",default=host)}
    if qfirst(q,"allowInsecure","insecure").lower() in ("1","true","yes"): t["insecure"]=True
    alpn=qfirst(q,"alpn")
    if alpn: t["alpn"]=alpn.split(",")
    return t


def to_singbox_outbound(config):
    """Convert common share-link forms to sing-box outbound objects.
    Unknown/complex formats are retained as unsupported, never discarded.
    """
    scheme=config.split("://",1)[0].lower()
    if scheme in ("vless","vmess","trojan","ss"):
        # Reuse the Xray parser and map its normalized outbound.
        x=convert_config(config); p=x["protocol"]
        if p=="vless":
            v=x["settings"]["vnext"][0]; user=v["users"][0]; st=x.get("streamSettings",{})
            out={"type":"vless","tag":"proxy","server":v["address"],"server_port":v["port"],"uuid":user["id"],"flow":user.get("flow","")}
            if st.get("security")=="tls":
                ts=st.get("tlsSettings",{}); out["tls"]={"enabled":True,"server_name":ts.get("serverName",v["address"]),"insecure":bool(ts.get("allowInsecure",False))}
                if ts.get("alpn"): out["tls"]["alpn"]=ts["alpn"]
            elif st.get("security")=="reality":
                rs=st.get("realitySettings",{}); out["tls"]={"enabled":True,"server_name":rs.get("serverName",v["address"]),"reality":{"enabled":True,"public_key":rs.get("password"),"short_id":rs.get("shortId","")},"utls":{"enabled":True,"fingerprint":rs.get("fingerprint","chrome")}}
            net=st.get("network","tcp")
            if net=="ws": out["transport"]={"type":"ws","path":st.get("wsSettings",{}).get("path","/"),"headers":st.get("wsSettings",{}).get("headers",{})}
            elif net=="grpc": out["transport"]={"type":"grpc","service_name":st.get("grpcSettings",{}).get("serviceName","")}
            elif net in ("httpupgrade","xhttp"): raise EngineUnsupported(f"sing-box VLESS transport {net} conversion requires version-specific mapping")
            return out
        if p=="vmess":
            v=x["settings"]["vnext"][0]; user=v["users"][0]; st=x.get("streamSettings",{})
            out={"type":"vmess","tag":"proxy","server":v["address"],"server_port":v["port"],"uuid":user["id"],"security":user.get("security","auto"),"alter_id":user.get("alterId",0)}
            if st.get("security")=="tls": out["tls"]={"enabled":True,"server_name":st.get("tlsSettings",{}).get("serverName",v["address"])}
            net=st.get("network","tcp")
            if net=="ws": out["transport"]={"type":"ws","path":st.get("wsSettings",{}).get("path","/"),"headers":st.get("wsSettings",{}).get("headers",{})}
            elif net=="grpc": out["transport"]={"type":"grpc","service_name":st.get("grpcSettings",{}).get("serviceName","")}
            elif net not in ("tcp",): raise EngineUnsupported(f"sing-box VMess transport {net} not mapped")
            return out
        if p=="trojan":
            v=x["settings"]["servers"][0]; st=x.get("streamSettings",{})
            out={"type":"trojan","tag":"proxy","server":v["address"],"server_port":v["port"],"password":v["password"]}
            if st.get("security")=="tls": out["tls"]={"enabled":True,"server_name":st.get("tlsSettings",{}).get("serverName",v["address"])}
            net=st.get("network","tcp")
            if net=="ws": out["transport"]={"type":"ws","path":st.get("wsSettings",{}).get("path","/"),"headers":st.get("wsSettings",{}).get("headers",{})}
            elif net=="grpc": out["transport"]={"type":"grpc","service_name":st.get("grpcSettings",{}).get("serviceName","")}
            elif net not in ("tcp",): raise EngineUnsupported(f"sing-box Trojan transport {net} not mapped")
            return out
        if p=="shadowsocks":
            v=x["settings"]["servers"][0]
            return {"type":"shadowsocks","tag":"proxy","server":v["address"],"server_port":v["port"],"method":v["method"],"password":v["password"]}
    if scheme in ("hysteria2","hy2"):
        u,q,host,port=_url_parts(config); password=unquote(u.username or "")
        if not password: raise EngineUnsupported("Hysteria2 password missing")
        out={"type":"hysteria2","tag":"proxy","server":host,"server_port":port,"password":password,"tls":_tls(q,host,True)}
        obfs=qfirst(q,"obfs")
        if obfs: out["obfs"]={"type":obfs,"password":qfirst(q,"obfs-password","obfs_password")}
        return out
    if scheme in ("tuic",):
        u,q,host,port=_url_parts(config); cred=unquote(u.username or ""); pwd=unquote(u.password or "")
        if not cred or not pwd: raise EngineUnsupported("TUIC requires UUID:password credentials")
        out={"type":"tuic","tag":"proxy","server":host,"server_port":port,"uuid":cred,"password":pwd,"tls":_tls(q,host,True),"congestion_control":qfirst(q,"congestion_control",default="bbr"),"udp_relay_mode":qfirst(q,"udp_relay_mode",default="native")}
        return out
    if scheme=="anytls":
        u,q,host,port=_url_parts(config); pwd=unquote(u.username or "")
        if not pwd: raise EngineUnsupported("AnyTLS password missing")
        return {"type":"anytls","tag":"proxy","server":host,"server_port":port,"password":pwd,"tls":_tls(q,host,True)}
    if scheme=="shadowtls":
        u,q,host,port=_url_parts(config); pwd=unquote(u.username or "")
        if not pwd: raise EngineUnsupported("ShadowTLS password missing")
        return {"type":"shadowtls","tag":"proxy","server":host,"server_port":port,"password":pwd,"version":int(qfirst(q,"version",default="3")),"tls":{"enabled":True,"server_name":qfirst(q,"sni","host",default=host)}}
    if scheme in ("socks","socks5"):
        u,q,host,port=_url_parts(config); out={"type":"socks","tag":"proxy","server":host,"server_port":port}
        if u.username is not None: out.update({"username":unquote(u.username),"password":unquote(u.password or "")})
        return out
    if scheme in ("http","https"):
        u,q,host,port=_url_parts(config); out={"type":"http","tag":"proxy","server":host,"server_port":port}
        if u.username is not None: out.update({"username":unquote(u.username),"password":unquote(u.password or "")})
        if scheme=="https": out["tls"]={"enabled":True,"server_name":qfirst(q,"sni",default=host)}
        return out
    if scheme in ("hysteria","hy"):
        u,q,host,port=_url_parts(config); auth=unquote(u.username or "")
        out={"type":"hysteria","tag":"proxy","server":host,"server_port":port,"auth_str":auth,"tls":_tls(q,host,True)}
        up=qfirst(q,"upmbps","up_mbps"); down=qfirst(q,"downmbps","down_mbps")
        if up: out["up_mbps"]=int(up)
        if down: out["down_mbps"]=int(down)
        return out
    if scheme=="ssh":
        u,q,host,port=_url_parts(config); user=unquote(u.username or "root"); pwd=unquote(u.password or "")
        if not pwd: raise EngineUnsupported("SSH password URI missing; key-based SSH requires explicit key material")
        return {"type":"ssh","tag":"proxy","server":host,"server_port":port,"user":user,"password":pwd}
    raise EngineUnsupported(f"No installed engine adapter for URI scheme: {scheme}")


def test_singbox_connection(binary, outbound):
    port=free_port(); cfg={"log":{"level":"error"},"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":port}],"outbounds":[outbound]}
    temp=None; proc=None; sock=None; tls=None
    try:
        with tempfile.NamedTemporaryFile("w",suffix=".json",encoding="utf-8",delete=False) as f: json.dump(cfg,f); temp=f.name
        check=subprocess.run([str(binary),"check","-c",temp],capture_output=True,text=True,timeout=20)
        if check.returncode: raise ConfigValidationError(((check.stdout or "")+"\n"+(check.stderr or ""))[-1600:])
        flags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0
        proc=subprocess.Popen([str(binary),"run","-c",temp],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
        deadline=time.monotonic()+20; last=None
        while time.monotonic()<deadline:
            if proc.poll() is not None:
                raise InfrastructureError("sing-box exited before SOCKS listener started")
            try:
                sock=socks_open_listener(port)
                break
            except (ConnectionRefusedError, TimeoutError, OSError) as e:
                last=e
                time.sleep(.15)
        if sock is None:
            raise InfrastructureError(f"sing-box SOCKS listener did not start: {last}")
        socks_request_connect(sock)
        ctx=ssl.create_default_context(); tls=ctx.wrap_socket(sock,server_hostname=TEST_HOST); sock=None; tls.settimeout(XRAY_TEST_TIMEOUT)
        tls.sendall(f"GET {TEST_PATH} HTTP/1.1\r\nHost: {TEST_HOST}\r\nUser-Agent: V2RayPulseXRX/{APP_VERSION}\r\nConnection: close\r\n\r\n".encode("ascii"))
        response=b""
        while len(response)<8192 and b"\r\n\r\n" not in response:
            chunk=tls.recv(2048)
            if not chunk: break
            response+=chunk
        line=response.split(b"\r\n",1)[0].decode("latin1",errors="replace")
        m=re.search(r"\s(\d{3})\s",line)
        if not m: raise ConfigTestFailure("No valid HTTP response through sing-box")
        if int(m.group(1))!=204: raise ConfigTestFailure(f"Unexpected test endpoint HTTP {m.group(1)}: {line}")
        return True,line
    except ConfigValidationError: raise
    except InfrastructureError: raise
    except ConfigTestFailure: raise
    except Exception as e: raise ConfigTestFailure(f"sing-box connection failed: {e}") from e
    finally:
        for sck in (tls,sock):
            if sck:
                try: sck.close()
                except Exception: pass
        if proc:
            try: proc.terminate(); proc.wait(timeout=2)
            except Exception:
                try: proc.kill()
                except Exception: pass
        if temp:
            try: Path(temp).unlink(missing_ok=True)
            except Exception: pass

def config_identity(c):
    try: return ("parsed",json.dumps(convert_config(c),sort_keys=True,separators=(",",":"),ensure_ascii=False))
    except Exception: return ("raw",clean_config(c))


def deduplicate_all_configs():
    allc=read_configs(ALL_FILE); green=read_configs(GREEN_FILE); db=load_database(); records=db["configs"]
    if not allc: return 0,0,0
    groups={}
    for c in allc: groups.setdefault(config_identity(c),[]).append(c)
    def quality(c):
        r=records.get(config_hash(c),{})
        return (int(c in green),int(r.get("last_success",0) or 0),-int(r.get("failure_count",0) or 0),int(r.get("last_test",0) or 0),c)
    survivors={k:max(v,key=quality) for k,v in groups.items()}
    newall=set(survivors.values()); newgreen={survivors[config_identity(c)] for c in green if config_identity(c) in survivors}
    removed=len(allc)-len(newall)
    if removed:
        backup=BASE/"backups"/time.strftime("dedupe_%Y%m%d_%H%M%S"); backup.mkdir(parents=True,exist_ok=True)
        for f in [ALL_FILE,GREEN_FILE,DATABASE_FILE,*ALL_PROTOCOL_FILES.values(),*GREEN_PROTOCOL_FILES.values()]:
            if f.exists(): shutil.copy2(f,backup/f.name)
        for members in groups.values():
            survivor=max(members,key=quality); sh=config_hash(survivor)
            candidates=[records.get(config_hash(x)) for x in members if isinstance(records.get(config_hash(x)),dict)]
            if sh not in records and candidates: records[sh]=copy.deepcopy(max(candidates,key=lambda r:(r.get("last_success",0),-r.get("failure_count",0))))
            for x in members:
                if x!=survivor: records.pop(config_hash(x),None)
        db["dedupe_last_run"]=int(time.time()); save_database(db)
    write_config_files(newall,newgreen)
    log.info("Deduplication: %d -> %d; removed %d",len(allc),len(newall),removed)
    return len(allc),removed,len(newgreen)

# ---------------- Xray ----------------
class InfrastructureError(RuntimeError): pass
class ConfigValidationError(ValueError): pass
class ConfigTestFailure(RuntimeError): pass


def locate_xray():
    candidates=[]
    if os.getenv("XRAY_PATH"): candidates.append(Path(os.environ["XRAY_PATH"]))
    if os.name=="nt": candidates += [Path(r"C:\v2rayN-windows-64\bin\xray\xray.exe"),Path(r"C:\v2rayN-windows-64\bin\xray.exe")]
    candidates += [TOOLS/("xray.exe" if os.name=="nt" else "xray"),BASE/("xray.exe" if os.name=="nt" else "xray")]
    found=shutil.which("xray")
    if found: candidates.append(Path(found))
    return next((p for p in candidates if p.is_file()),None)


def get_xray():
    found=locate_xray()
    if found: return found
    system=platform.system().lower(); machine=platform.machine().lower()
    if system=="windows": asset,exe="Xray-windows-64.zip","xray.exe"
    elif system=="linux" and machine in ("x86_64","amd64"): asset,exe="Xray-linux-64.zip","xray"
    else: raise InfrastructureError(f"Automatic Xray download unsupported on {system}/{machine}")
    url=f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"
    log.info("Downloading official Xray release: %s",asset)
    r=requests.get(url,timeout=180); r.raise_for_status()
    archive=TOOLS/asset; archive.write_bytes(r.content)
    target_dir=TOOLS/"xray_core"; target_dir.mkdir(exist_ok=True)
    try:
        with zipfile.ZipFile(archive) as z:
            member=next((n for n in z.namelist() if Path(n).name==exe),None)
            if not member: raise InfrastructureError("Xray executable missing from release archive")
            target=target_dir/exe
            with z.open(member) as src: target.write_bytes(src.read())
    finally: archive.unlink(missing_ok=True)
    if os.name!="nt": target.chmod(0o755)
    return target


def free_port():
    with socket.socket() as s: s.bind(("127.0.0.1",0)); return s.getsockname()[1]


def recv_exact(sock,n):
    data=b""
    while len(data)<n:
        chunk=sock.recv(n-len(data))
        if not chunk: raise ConnectionError("SOCKS connection closed unexpectedly")
        data+=chunk
    return data


def socks_open_listener(port):
    """Connect only to the local SOCKS listener; do not wait on the remote proxy yet."""
    s=socket.create_connection(("127.0.0.1",port),timeout=1.0)
    try:
        s.settimeout(2.0)
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s,2)!=b"\x05\x00":
            raise InfrastructureError("Local SOCKS5 negotiation failed")
        return s
    except Exception:
        s.close()
        raise


def socks_request_connect(s):
    """Ask the local engine to connect through the remote proxy to the test host."""
    s.settimeout(XRAY_TEST_TIMEOUT)
    host=TEST_HOST.encode("idna")
    s.sendall(b"\x05\x01\x00\x03"+bytes([len(host)])+host+(443).to_bytes(2,"big"))
    h=recv_exact(s,4)
    if h[0]!=5:
        raise ConfigTestFailure("Invalid SOCKS5 CONNECT response from engine")
    if h[1]!=0:
        raise ConfigTestFailure(f"Proxy CONNECT rejected (SOCKS code {h[1]})")
    if h[3]==1:
        recv_exact(s,4)
    elif h[3]==3:
        recv_exact(s,recv_exact(s,1)[0])
    elif h[3]==4:
        recv_exact(s,16)
    else:
        raise ConfigTestFailure("Invalid SOCKS address type in CONNECT response")
    recv_exact(s,2)
    return s


def test_xray_connection(xray,outbound):
    port=free_port(); cfg={"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[outbound]}
    temp=None; proc=None; sock=None; tls=None
    try:
        with tempfile.NamedTemporaryFile("w",suffix=".json",encoding="utf-8",delete=False) as f: json.dump(cfg,f); temp=f.name
        try: check=subprocess.run([str(xray),"run","-test","-c",temp],capture_output=True,text=True,timeout=15)
        except Exception as e: raise InfrastructureError(f"Xray config validation could not run: {e}") from e
        if check.returncode: raise ConfigValidationError(((check.stdout or "")+"\n"+(check.stderr or ""))[-1500:])
        flags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0
        try: proc=subprocess.Popen([str(xray),"run","-c",temp],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
        except OSError as e: raise InfrastructureError(f"Cannot start Xray: {e}") from e
        deadline=time.monotonic()+XRAY_START_TIMEOUT; last=None
        while time.monotonic()<deadline:
            if proc.poll() is not None:
                raise InfrastructureError("Xray exited before SOCKS listener started")
            try:
                sock=socks_open_listener(port)
                break
            except (ConnectionRefusedError, TimeoutError, OSError) as e:
                last=e
                time.sleep(.15)
        if sock is None:
            raise InfrastructureError(f"Local SOCKS listener did not start: {last}")
        try:
            socks_request_connect(sock)
            ctx=ssl.create_default_context(); tls=ctx.wrap_socket(sock,server_hostname=TEST_HOST); sock=None; tls.settimeout(XRAY_TEST_TIMEOUT)
            tls.sendall(f"GET {TEST_PATH} HTTP/1.1\r\nHost: {TEST_HOST}\r\nUser-Agent: V2RayPulseXRX/{APP_VERSION}\r\nConnection: close\r\n\r\n".encode("ascii"))
            response=b""
            while len(response)<8192 and b"\r\n\r\n" not in response:
                chunk=tls.recv(2048)
                if not chunk: break
                response+=chunk
            line=response.split(b"\r\n",1)[0].decode("latin1",errors="replace")
        except Exception as e: raise ConfigTestFailure(f"HTTPS through proxy failed: {e}") from e
        m=re.search(r"\s(\d{3})\s",line)
        if not m: raise ConfigTestFailure("No valid HTTP response through proxy")
        status=int(m.group(1))
        # Google's generate_204 endpoint should return 204. Other responses can be captive portals.
        if status!=204: raise ConfigTestFailure(f"Unexpected test endpoint HTTP {status}: {line}")
        return True,line
    finally:
        for s in (tls,sock):
            if s:
                try: s.close()
                except Exception: pass
        if proc:
            try: proc.terminate(); proc.wait(timeout=2)
            except Exception:
                try: proc.kill()
                except Exception: pass
        if temp:
            try: Path(temp).unlink(missing_ok=True)
            except Exception: pass


# Direct-internet health checks. These are ONLY for the runner's own internet
# connectivity; proxy/config tests continue using TEST_HOST/TEST_PATH above.
# Each endpoint has its own expected response so captive-portal pages are not
# mistaken for a healthy internet connection.
PREFLIGHT_ENDPOINTS = (
    ("Google", "https://www.gstatic.com/generate_204", 204, None),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204", 204, None),
    ("Microsoft", "https://www.msftconnecttest.com/connecttest.txt", 200, "Microsoft Connect Test"),
    ("Apple", "https://captive.apple.com/hotspot-detect.html", 200, "Success"),
    ("Mozilla", "https://detectportal.firefox.com/success.txt", 200, "success"),
)


def preflight():
    failures=[]
    for name,url,expected_status,expected_body in PREFLIGHT_ENDPOINTS:
        try:
            r=requests.get(url,headers=HEADERS,timeout=(5,8),allow_redirects=True)
            if r.status_code!=expected_status:
                raise ValueError(f"expected HTTP {expected_status}, got {r.status_code}")
            if expected_body and expected_body.lower() not in r.text.lower():
                raise ValueError("response body did not contain the expected verification text")
            log.info("Direct network preflight passed via %s (HTTP %d)",name,r.status_code)
            return
        except (requests.RequestException,ValueError) as e:
            failures.append(f"{name}: {type(e).__name__}: {str(e)[:180]}")
            log.warning("Preflight endpoint failed: %s (%s)",name,e)
    raise InfrastructureError("All 5 direct-internet preflight endpoints failed: " + " | ".join(failures))


def preflight_retry():
    # Each attempt checks all five independent providers in order and succeeds
    # as soon as any one endpoint returns its expected response.
    try: preflight(); return
    except InfrastructureError as e: log.warning("Preflight round failed: %s",e)
    for i in range(1,NETWORK_MAX_RETRIES+1):
        log.warning("Waiting %ds before checking all 5 endpoints again (%d/%d)",NETWORK_RETRY_INTERVAL,i,NETWORK_MAX_RETRIES)
        time.sleep(NETWORK_RETRY_INTERVAL)
        try: preflight(); return
        except InfrastructureError as e: log.warning("Preflight retry round %d failed: %s",i,e)
    raise InfrastructureError("Internet unavailable on all 5 endpoints after retries; aborting without updating failure counters")


def test_one(engines,c):
    xray,singbox=engines
    errors=[]; runnable=False
    # Prefer Xray for its native protocol/transport coverage.
    if xray is not None and protocol_of(c) in ("vless","vmess","trojan","ss"):
        try:
            outbound=convert_config(c); runnable=True
            test_xray_connection(xray,outbound)
            return "success","Xray HTTP 204"
        except (ValueError,ConfigValidationError) as e: errors.append(f"Xray config: {str(e)[:240]}")
        except ConfigTestFailure as e: runnable=True; errors.append(f"Xray connection: {str(e)[:240]}")
        except InfrastructureError: raise
    # sing-box is the second engine and also a fallback for Xray link variants.
    if singbox is not None:
        try:
            outbound=to_singbox_outbound(c); runnable=True
            test_singbox_connection(singbox,outbound)
            return "success","sing-box HTTP 204"
        except EngineUnsupported as e:
            errors.append(str(e))
        except ConfigValidationError as e:
            errors.append(f"sing-box config: {str(e)[:240]}")
        except ConfigTestFailure as e:
            runnable=True; errors.append(f"sing-box connection: {str(e)[:240]}")
        except InfrastructureError: raise
        except Exception as e:
            errors.append(f"sing-box adapter: {str(e)[:240]}")
    if runnable: return "failed"," | ".join(errors)[:500]
    if not errors: errors.append("No compatible engine is installed/available")
    return "unsupported"," | ".join(errors)[:500]


def test_one_safe(engines, config):
    """Never let a single malformed/unsupported config abort the whole run."""
    try:
        return test_one(engines, config)
    except Exception as exc:
        # Engine startup/runtime errors tied to this individual attempt are quarantined
        # as unsupported for this run. They must not increment the server failure count.
        detail = f"Skipped after isolated test error ({type(exc).__name__}): {str(exc)[:360]}"
        log.exception("SKIPPED %s: isolated test error", protocol_of(config))
        return "unsupported", detail


def run_green(all_configs,workers=DEFAULT_WORKERS):
    all_configs=set(all_configs)
    if not all_configs: return set(),set()
    if workers<1: raise ValueError("workers must be >= 1")
    xray=singbox=None
    try:
        xray=get_xray()
        v=subprocess.run([str(xray),"version"],capture_output=True,text=True,timeout=10)
        if v.returncode: raise InfrastructureError("Xray version check failed")
        log.info("Engine available: %s",(v.stdout or v.stderr).splitlines()[0])
    except Exception as e: log.warning("Xray engine unavailable: %s",e)
    try:
        singbox=get_singbox()
        sv=subprocess.run([str(singbox),"version"],capture_output=True,text=True,timeout=10)
        if sv.returncode: raise InfrastructureError("sing-box version check failed")
        log.info("Engine available: %s",(sv.stdout or sv.stderr).splitlines()[0])
    except Exception as e: log.warning("sing-box engine unavailable: %s",e)
    if xray is None and singbox is None: raise InfrastructureError("Neither Xray nor sing-box is available; no configs were tested")
    preflight_retry()
    db=copy.deepcopy(load_database()); records=db["configs"]
    previous_green=read_configs(GREEN_FILE)&all_configs
    green=set(); remove=set(); counts=Counter(); ordered=sorted(all_configs)
    log.info("Starting real proxy connectivity tests: %d configs / %d workers",len(ordered),workers)
    # Bounded batches prevent thousands of queued subprocess tasks.
    for start in range(0,len(ordered),workers):
        batch=ordered[start:start+workers]; results=[]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures={pool.submit(test_one_safe,(xray,singbox),c):c for c in batch}
            for fut in as_completed(futures):
                c=futures[fut]
                try:
                    status,detail=fut.result()
                except Exception as e:
                    status,detail="unsupported",f"Skipped after worker error ({type(e).__name__}): {str(e)[:360]}"
                    log.exception("SKIPPED %s: worker-level error",protocol_of(c))
                results.append((c,status,detail))
        failed=sum(s=="failed" for _,s,_ in results)
        if failed>=max(3,(len(batch)+1)//2):
            try: preflight()
            except InfrastructureError: raise InfrastructureError("Internet/preflight failed during batch; no counters committed")
        # Apply only after the entire batch has completed.
        for c,status,detail in results:
            digest=config_hash(c); now=int(time.time()); rec=records.setdefault(digest,{"protocol":protocol_of(c),"failure_count":0,"first_seen":now})
            rec.update({"protocol":protocol_of(c),"last_seen":now,"last_test":now})
            if status=="unsupported":
                # User policy: unsupported/skipped configs count as one consecutive
                # failure per workflow run and are removed after the same threshold.
                rec["failure_count"]=int(rec.get("failure_count",0))+1
                rec["test_status"]="unsupported_or_skipped"
                rec["last_error"]=detail
                counts["unsupported"]+=1
                counts["failed"]+=1
                log.warning("SKIPPED/UNSUPPORTED %s (%d/%d removal strikes): %s",
                            protocol_of(c),rec["failure_count"],MAX_CONSECUTIVE_FAILURES,detail[:160])
                if rec["failure_count"]>=MAX_CONSECUTIVE_FAILURES:
                    remove.add(c)
                    log.warning("REMOVE %s after %d consecutive skipped/failed runs",
                                protocol_of(c),rec["failure_count"])
                elif c in previous_green:
                    green.add(c)
                continue
            if status=="failed":
                rec["failure_count"]=int(rec.get("failure_count",0))+1; rec["test_status"]="failed"; rec["last_error"]=detail; counts["failed"]+=1
                log.warning("FAILED %s (%d/%d): %s",protocol_of(c),rec["failure_count"],MAX_CONSECUTIVE_FAILURES,detail[:160])
                if rec["failure_count"]>=MAX_CONSECUTIVE_FAILURES: remove.add(c)
                continue
            green.add(c); rec["failure_count"]=0; rec["last_success"]=now; rec["test_status"]="green"; rec.pop("last_error",None); counts["success"]+=1
            log.info("GREEN %s",protocol_of(c))
        counts["tested"]+=len(results)
        log.info("Progress %d/%d | green=%d failed=%d unsupported=%d removed=%d",min(start+len(batch),len(ordered)),len(ordered),counts["success"],counts["failed"],counts["unsupported"],len(remove))
        # Strong safety stop: avoid bulk removals when the first sample is almost entirely failing.
        if counts["tested"]>=50 and counts["failed"]>=49 and counts["success"]<=1:
            raise InfrastructureError("Safety stop: 49+ of first 50 failed. No database changes committed; inspect Xray/network compatibility.")
    after=all_configs-remove
    # Keep a small database tombstone for removed configs. Telegram collection may
    # rediscover the same URI on the next run; retaining failure_count ensures it
    # does not restart at strike 1 every time it is recollected.
    for c in remove:
        rec=records.setdefault(config_hash(c),{"protocol":protocol_of(c),"first_seen":int(time.time())})
        rec["protocol"]=protocol_of(c)
        rec["test_status"]="removed_after_consecutive_failures"
        rec["removed_at"]=int(time.time())
    db["last_run"]=int(time.time()); db["last_summary"]={**dict(counts),"removed":len(remove),"engines":["Xray-core","sing-box"]}
    save_database(db)
    log.info("Testing complete: tested=%d green=%d failed=%d unsupported=%d removed=%d",counts["tested"],counts["success"],counts["failed"],counts["unsupported"],len(remove))
    return green,after

# ---------------- CLI ----------------
def main():
    ap=argparse.ArgumentParser(description="V2RayPulseXRX 1.7.3: collect -> dedupe -> real multi-engine test -> publish Green")
    ap.add_argument("mode",nargs="?",choices=("all","collect","green","preflight","dedupe"),default="all")
    ap.add_argument("--workers",type=int,default=int(os.getenv("V2RAYPULSEXRX_WORKERS",DEFAULT_WORKERS)))
    args=ap.parse_args()
    if args.workers<1: ap.error("--workers must be positive")
    print(f"\n========== V2RayPulseXRX v{APP_VERSION} ==========" )
    if args.mode=="preflight":
        x=get_xray(); v=subprocess.run([str(x),"version"],capture_output=True,text=True,timeout=10,check=True); print((v.stdout or v.stderr).splitlines()[0]); preflight(); print("Preflight passed; no configs tested."); return 0
    if args.mode=="dedupe":
        before,removed,green=deduplicate_all_configs(); print(f"All: {before} -> {before-removed}; removed={removed}; Green={green}"); return 0
    allc=read_configs(ALL_FILE)
    if args.mode in ("all","collect"):
        new,errors,ignored=collect_configs(); old=len(allc); allc.update(new); write_config_files(allc,read_configs(GREEN_FILE))
        log.info("All configs: %d existing + %d new = %d",old,len(allc)-old,len(allc))
        if args.mode=="collect": print(f"Collection done. All={len(allc)} channel_errors={errors} ignored={ignored}"); return 0
        deduplicate_all_configs(); allc=read_configs(ALL_FILE)
    if args.mode=="green": allc=read_configs(ALL_FILE)
    green,after=run_green(allc,args.workers); write_config_files(after,green)
    print("\n========== FINAL RESULT ==========")
    print("All:",len(after)); print("Green:",len(green)); print("Removed after 3 failed connection tests:",len(allc-after))
    for p in PROTOCOLS: print(f"{p.upper():10}: {sum(protocol_of(x)==p for x in green)} Green")
    extras=Counter(protocol_of(x) for x in after if protocol_of(x) not in PROTOCOLS)
    if extras: print("Other schemes:",dict(extras))
    print("All file:",ALL_FILE); print("Green file:",GREEN_FILE); return 0

if __name__=="__main__":
    try: sys.exit(main())
    except KeyboardInterrupt: print("\nInterrupted; unfinished staged results were not committed."); sys.exit(130)
    except Exception as e: log.exception("Fatal error: %s",e); print("\nFatal error:",e); sys.exit(1)
