#!/usr/bin/env python3
"""Parental control on top of AdGuard Home: per-profile site blocking for
devices given by IP or MAC, with a manual switch and weekly time windows.
Status/config page on port 9090. See README.md."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import signal
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import parse as urlparse
from urllib import request as urlreq
from urllib.error import HTTPError

# ---------- config ----------
def load_env_file(path):
    """KEY=VALUE lines from .env, overriding the process env.
    Read at startup so a plain restart picks up edits."""
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ[k.strip()] = v.strip().strip("\"'")
    except FileNotFoundError:
        pass


APP_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.getenv("ENV_FILE", os.path.join(APP_DIR, ".env"))
load_env_file(ENV_FILE)

AGH_URL = os.getenv("AGH_URL", "http://192.168.1.1:3000/control").rstrip("/")
AGH_USER = os.getenv("AGH_USER", "")
AGH_PASS = os.getenv("AGH_PASS", "")
# GL.iNet router base URL (e.g. http://192.168.8.1). When set, AGH_USER/AGH_PASS
# are the router login and AdGuard is called with the router session cookie.
GLINET_URL = os.getenv("GLINET_URL", "").rstrip("/")
# OpenWrt LuCI base URL (e.g. http://192.168.1.1), used only to resolve MAC
# addresses to their current IPs. Empty = MAC entries stay unresolved.
OPENWRT_URL = os.getenv("OPENWRT_URL", "").rstrip("/")
OPENWRT_USER = os.getenv("OPENWRT_USER", "root")
OPENWRT_PASS = os.getenv("OPENWRT_PASS", "")
# Where AdGuard downloads this app's blocklist, e.g. http://<this-host>:9090/filter.txt
# (an address of this app that AdGuard can reach). Set = the rules live in one
# AdGuard filter list; empty = they are written to AdGuard's custom rules.
FILTER_URL = os.getenv("FILTER_URL", "").strip()
LIST_NAME = "Parental control (adguard-toggle)"
# Sites given to the seeded profiles when profiles.json does not exist yet.
DEFAULT_SITES = os.getenv("SITES", "pinterest.com tiktok.com").split()
DATA_DIR = os.getenv("DATA_DIR", os.path.join(APP_DIR, "data"))
PROFILES_FILE = os.path.join(DATA_DIR, "profiles.json")
STATE_FILE = os.path.join(DATA_DIR, "state.json")
POLL_SECONDS = int(os.getenv("POLL_SECONDS", "30"))
WEB_PORT = int(os.getenv("WEB_PORT", "9090"))
# TODO: add login for the web page (not needed for now, LAN only)

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
SEED = [  # first start only; devices are added in the web page
    {"id": "kid-1", "name": "Kid 1", "clients": []},
    {"id": "kid-2", "name": "Kid 2", "clients": []},
    {"id": "tv", "name": "TV", "clients": []},
]

# ---------- shared state ----------
lock = threading.Lock()
wake = threading.Event()
stop = False
profiles = []   # profiles.json: [{id, name, clients, sites, schedule}]
rt = {          # state.json: survives restarts
    "blocked": {},      # id -> bool, the switch position
    "source": {},       # id -> "manual" | "schedule" | "recovered"
    "in_window": {},    # id -> bool, last seen schedule state (edge detection)
    "checked_at": None, # last tick, to catch schedule edges missed while stopped
    "owned_rules": [],  # exact rules this app last wrote to AdGuard
    "mac_ips": {},      # last known MAC -> [ips], used while the router is unreachable
}
hosts = {"map": {}, "time": None, "error": None}  # MAC -> [ips] from OpenWrt
last_apply = None
recovering = False  # state.json was lost: adopt switch positions from AdGuard
startup = True      # report a startup check after the first AdGuard sync
history = deque(maxlen=30)
applied = None  # profile ids whose block AdGuard has; None until the first sync


def log(msg):
    print(f"{datetime.now():%F %T} {msg}", flush=True)


def ts(t):
    return t.isoformat(timespec="seconds") if t else None


def event(ok, message):
    entry = {"time": ts(datetime.now()), "ok": ok, "message": message}
    history.appendleft(entry)
    log(f"{'OK' if ok else 'ERROR'} {message}")
    return entry


# ---------- storage ----------
def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def save_profiles():
    write_json(PROFILES_FILE, {"profiles": profiles})


def save_state():
    write_json(STATE_FILE, rt)


def load_data():
    """Load profiles and state and repair what can be repaired. A broken
    profiles.json stops the app (it is the user's config, never overwritten).
    A missing or broken state.json turns on recovery from AdGuard."""
    global profiles, recovering
    try:
        with open(PROFILES_FILE) as f:
            profiles = [validate_profile(p, p.get("id")) for p in json.load(f)["profiles"]]
    except FileNotFoundError:
        profiles = [validate_profile({**p, "sites": DEFAULT_SITES,
                                      "schedule": {"enabled": False, "windows": [
                                          {"days": [0, 1, 2, 3, 6], "start": "21:00", "end": "07:00"}]}},
                                     p["id"]) for p in SEED]
        save_profiles()
        log(f"created {PROFILES_FILE} with {len(profiles)} profiles")
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"{PROFILES_FILE} is invalid ({type(e).__name__}: {e}). "
                         "Fix it, or delete it to start over with the default profiles.") from None
    ids = [p["id"] for p in profiles]
    if len(set(ids)) != len(ids):
        raise SystemExit(f"{PROFILES_FILE} has duplicate profile ids: {ids}")

    try:
        with open(STATE_FILE) as f:
            saved = json.load(f)
        rt.update({k: saved[k] for k in rt if k in saved})
    except FileNotFoundError:
        recovering = True
    except ValueError as e:
        os.replace(STATE_FILE, STATE_FILE + ".bad")
        log(f"{STATE_FILE} is unreadable ({e}), moved to state.json.bad")
        recovering = True
    if recovering:
        log("no saved state: switch positions will be taken from AdGuard's current rules")
    for k in ("blocked", "source", "in_window"):  # profiles removed by hand
        for pid in set(rt[k]) - set(ids):
            del rt[k][pid]
    hosts["map"] = dict(rt["mac_ips"])


# ---------- validation ----------
MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.I)
SITE_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63}$", re.I)
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def is_mac(c):
    return bool(MAC_RE.match(c))


def norm_client(c):
    c = c.strip()
    if is_mac(c):
        return c.lower().replace("-", ":")
    try:
        ipaddress.ip_network(c, strict=False)
    except ValueError:
        raise ValueError(f"not an IP, CIDR or MAC: {c!r}") from None
    return c


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "profile"


def validate_profile(body, pid):
    name = str(body.get("name", "")).strip()
    if not name:
        raise ValueError("name is required")
    clients = list(dict.fromkeys(norm_client(c) for c in body.get("clients", []) if c.strip()))
    sites = list(dict.fromkeys(s.strip().lower() for s in body.get("sites", []) if s.strip()))
    for s in sites:
        if not SITE_RE.match(s):
            raise ValueError(f"not a domain: {s!r}")
    sched = body.get("schedule") or {}
    windows = []
    for w in sched.get("windows", []):
        days = sorted({int(d) for d in w.get("days", [])})
        if not days or any(d < 0 or d > 6 for d in days):
            raise ValueError("each time window needs at least one day")
        if not (TIME_RE.match(w.get("start", "")) and TIME_RE.match(w.get("end", ""))):
            raise ValueError("times must be HH:MM")
        windows.append({"days": days, "start": w["start"], "end": w["end"]})
    return {"id": pid or slug(name), "name": name, "clients": clients, "sites": sites,
            "schedule": {"enabled": bool(sched.get("enabled")), "windows": windows},
            "drop_connections": bool(body.get("drop_connections"))}


# ---------- schedule ----------
def spans(p, now):
    """(start, end) datetimes of the profile's windows from yesterday to next week.
    end <= start means the window runs past midnight."""
    base = now.replace(hour=0, minute=0, second=0, microsecond=0)
    for w in p["schedule"]["windows"]:
        sh, sm = map(int, w["start"].split(":"))
        eh, em = map(int, w["end"].split(":"))
        for off in range(-1, 8):
            day = base + timedelta(days=off)
            if day.weekday() in w["days"]:
                s, e = day.replace(hour=sh, minute=sm), day.replace(hour=eh, minute=em)
                yield s, e + timedelta(days=1) if e <= s else e


def scheduled(p):
    return p["schedule"]["enabled"] and bool(p["schedule"]["windows"])


def in_window(p, now):
    return any(s <= now < e for s, e in spans(p, now))


def next_change(p, now):
    cur = in_window(p, now)
    for b in sorted({t for se in spans(p, now) for t in se if t > now}):
        if in_window(p, b) != cur:
            return b
    return None


# ---------- GL.iNet login ----------
ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def md5crypt(pw, salt):
    """$1$ MD5-crypt (the crypt module is gone in Python 3.13+)."""
    pw, salt = pw.encode(), salt.encode()[:8]
    alt = hashlib.md5(pw + salt + pw).digest()
    h = hashlib.md5(pw + b"$1$" + salt)
    for i in range(len(pw), 0, -16):
        h.update(alt[:min(16, i)])
    i = len(pw)
    while i:
        h.update(b"\0" if i & 1 else pw[:1])
        i >>= 1
    f = h.digest()
    for i in range(1000):
        c = hashlib.md5(pw if i & 1 else f)
        if i % 3:
            c.update(salt)
        if i % 7:
            c.update(pw)
        c.update(f if i & 1 else pw)
        f = c.digest()

    def to64(v, n):
        return "".join(ITOA64[(v >> (6 * k)) & 0x3f] for k in range(n))
    out = "".join(to64((f[a] << 16) | (f[b] << 8) | f[c], 4)
                  for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)))
    return f"$1${salt.decode()}${out}{to64(f[11], 2)}"


def post_json(url, obj):
    req = urlreq.Request(url, headers={"Content-Type": "application/json"},
                         data=json.dumps(obj).encode())
    with urlreq.urlopen(req, timeout=10) as r:
        return json.load(r)


def glinet_rpc(method, params):
    res = post_json(GLINET_URL + "/rpc", {"jsonrpc": "2.0", "id": 1, "method": method,
                                          "params": params})
    if "result" not in res:
        raise RuntimeError(f"GL.iNet {method} failed: {res.get('error')}")
    return res["result"]


def glinet_login():
    ch = glinet_rpc("challenge", {"username": AGH_USER})
    if ch.get("alg") != 1:
        raise RuntimeError(f"unsupported GL.iNet password alg {ch.get('alg')}")
    cipher = md5crypt(AGH_PASS, ch["salt"])
    h = hashlib.md5(f"{AGH_USER}:{cipher}:{ch['nonce']}".encode()).hexdigest()
    return glinet_rpc("login", {"username": AGH_USER, "hash": h})["sid"]


glinet_sid = None


# ---------- OpenWrt (MAC -> IP) ----------
ubus_sid = None


def ubus(obj, method, params, retry=True):
    global ubus_sid
    if not ubus_sid:
        ubus_sid = ubus_login()
    try:
        return ubus_raw(ubus_sid, obj, method, params)
    except PermissionError:
        ubus_sid = None  # session expired
        if retry:
            return ubus(obj, method, params, retry=False)
        raise


def ubus_login():
    return ubus_raw("0" * 32, "session", "login",
                    {"username": OPENWRT_USER, "password": OPENWRT_PASS})["ubus_rpc_session"]


def ubus_raw(sid, obj, method, params):
    res = post_json(OPENWRT_URL + "/ubus", {"jsonrpc": "2.0", "id": 1, "method": "call",
                                            "params": [sid, obj, method, params]})
    if "error" in res:
        raise PermissionError(f"ubus {obj}.{method}: {res['error'].get('message')}")
    code, *data = res["result"]
    if code == 6:
        raise PermissionError(f"ubus {obj}.{method}: permission denied")
    if code != 0:
        raise RuntimeError(f"ubus {obj}.{method} failed with code {code}")
    return data[0] if data else {}


def host_hints():
    """Router host hints: MAC -> {name, ipaddrs, ip6addrs}. Also refreshes `hosts`."""
    hints = ubus("luci-rpc", "getHostHints", {})
    hosts["map"] = {mac.lower(): h.get("ipaddrs", []) + h.get("ip6addrs", [])
                    for mac, h in hints.items()}
    hosts["time"], hosts["error"] = datetime.now(), None
    return hints


def refresh_hosts():
    """MAC -> current IPv4/IPv6 addresses, from the router's host hints."""
    try:
        host_hints()
    except Exception as e:  # noqa: BLE001 (keep the last good map)
        if hosts["error"] is None:
            log(f"OpenWrt host lookup failed: {e}")
        hosts["error"] = f"{type(e).__name__}: {e}"


# Router names: OpenWrt `dhcp host` sections, written like this shell function:
#   delete every host with the same MAC or name; uci add dhcp host; set name,
#   mac (uppercase) and, with a fixed IP, ip + dns='1'; uci commit dhcp.
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
router_lock = threading.Lock()  # one router write at a time


def static_hosts():
    """[{section, name, macs (lowercase), ip}] from the router's dhcp host sections."""
    res = ubus("uci", "get", {"config": "dhcp", "type": "host"}).get("values", {})
    out = []
    for sec, v in res.items():
        macs = v.get("mac", [])
        macs = macs.split() if isinstance(macs, str) else macs  # option or list
        out.append({"section": sec, "name": v.get("name", ""),
                    "macs": [m.lower() for m in macs], "ip": v.get("ip", "")})
    return out


def check_mac(mac):
    if not is_mac(mac):
        raise ValueError(f"not a MAC address: {mac!r}")
    return mac.lower().replace("-", ":")


def write_hosts(mac, drop, add=None):
    """Delete sections (and add one) in the router's dhcp config, save, read back.
    LuCI's login may not `uci commit`/`revert`, so this works like LuCI: stage the
    changes in a fresh session (nothing else staged there) and `uci apply` them,
    which commits and reloads dnsmasq. On failure the session is dropped unapplied."""
    sid = ubus_login()
    try:
        for sec in drop:
            ubus_raw(sid, "uci", "delete", {"config": "dhcp", "section": sec})
        if add:
            ubus_raw(sid, "uci", "add", {"config": "dhcp", "type": "host", "values": add})
        ubus_raw(sid, "uci", "apply", {"rollback": False})
    finally:
        try:
            ubus_raw(sid, "session", "destroy", {})
        except Exception:  # noqa: BLE001 (it expires on its own)
            pass
    # Check the end state, not section ids: uci reuses the id of a deleted section.
    mine = [h for h in static_hosts() if mac in h["macs"]
            or (add and h["name"].lower() == add["name"].lower())]
    if add:
        saved = (len(mine) == 1 and mine[0]["name"] == add["name"]
                 and mine[0]["ip"] == add.get("ip", ""))
    else:
        saved = not mine
    if not saved:
        raise RuntimeError("the router did not save the change, try again")


def set_host(name, mac, ip="", move=False):
    """Give a MAC a router name, and a fixed IPv4 if ip is set."""
    mac, name, ip = check_mac(mac), (name or "").strip(), (ip or "").strip()
    if not HOSTNAME_RE.match(name):
        raise ValueError("name: letters, digits and '-' only, 1-63 characters, "
                         "not starting or ending with '-'")
    if ip:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            raise ValueError(f"not an IPv4 address: {ip!r}") from None
    with router_lock:
        current = static_hosts()
        for h in current:
            if mac in h["macs"]:
                continue
            if ip and h["ip"] == ip:
                raise ValueError(f"{ip} is already the fixed IP of "
                                 f"{h['name'] or ', '.join(h['macs'])}")
            if h["name"].lower() == name.lower() and not move:
                raise LookupError(f"'{h['name']}' is set for {', '.join(h['macs']).upper()}")
        drop = [h["section"] for h in current
                if mac in h["macs"] or h["name"].lower() == name.lower()]
        add = {"name": name, "mac": mac.upper()}
        if ip:
            add.update(ip=ip, dns="1")
        write_hosts(mac, drop, add)


def remove_host(mac):
    """Remove a MAC's router name. Returns the number of sections removed."""
    mac = check_mac(mac)
    with router_lock:
        drop = [h["section"] for h in static_hosts() if mac in h["macs"]]
        if drop:
            write_hosts(mac, drop)
    return len(drop)


def resolve(p):
    """(ids usable in $client=, MACs without a known IP)."""
    ids, missing = [], []
    for c in p["clients"]:
        if is_mac(c):
            ips = hosts["map"].get(c)
            (ids.extend(ips) if ips else missing.append(c))
        else:
            ids.append(c)
    return sorted(set(ids)), missing


def rules_for(p):
    ids, _ = resolve(p)
    if not ids:  # never fall back to a global rule
        return []
    return [f"||{s}^$client={'|'.join(ids)}" for s in p["sites"]]


# ---------- AdGuard API ----------
def agh(path, body=None, retry=True):
    global glinet_sid
    req = urlreq.Request(AGH_URL + path, method="POST" if body is not None else "GET")
    if GLINET_URL:
        if not glinet_sid:
            glinet_sid = glinet_login()
        req.add_header("Cookie", f"Admin-Token={glinet_sid}")
    elif AGH_USER:
        tok = base64.b64encode(f"{AGH_USER}:{AGH_PASS}".encode()).decode()
        req.add_header("Authorization", f"Basic {tok}")
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urlreq.urlopen(req, data=data, timeout=10) as r:
            raw = r.read()
            try:
                return json.loads(raw) if raw.strip() else None
            except ValueError:  # some calls answer plain text, e.g. add_url "OK 12 rules"
                return raw.decode(errors="replace")
    except HTTPError as e:
        if GLINET_URL and retry and e.code in (401, 403):  # session expired
            glinet_sid = None
            return agh(path, body, retry=False)
        raise


def adopt(current, listed):
    """After losing state.json: a profile whose rules are in AdGuard's custom
    rules, or that the filter list URL names as blocked (`listed`), is blocked.
    Profiles the schedule already decided this tick are left alone."""
    for p in profiles:
        rules = rules_for(p)
        if p["id"] not in rt["blocked"] and (rules or p["id"] in listed):
            rt["blocked"][p["id"]] = p["id"] in listed or any(r in current for r in rules)
            rt["source"][p["id"]] = "recovered"
    save_state()


def list_body(blocked):
    """The filter list served at FILTER_URL: one commented section per blocked profile."""
    out = [f"! Title: {LIST_NAME}", "! Written by adguard-toggle. Edit the profiles in its web page.",
           "! Placeholder so the list is never empty:", "||adguard-toggle.invalid^"]
    for p in blocked:
        rules = rules_for(p)
        out += ["", f"! {p['name']}: blocked" + ("" if rules else " (no resolved devices, no rules)")] + rules
    return "\n".join(out) + "\n"


def list_url(body, blocked):
    """FILTER_URL plus a version, so a change makes AdGuard download (only) this
    list again, and the blocked profile ids, so a lost state.json can be recovered."""
    q = urlparse.urlencode({"v": hashlib.sha1(body.encode()).hexdigest()[:12],
                            "b": ",".join(p["id"] for p in blocked)})
    return f"{FILTER_URL}{'&' if '?' in FILTER_URL else '?'}{q}"


def url_base(u):
    return u.split("?", 1)[0]


def sync_list(filters, url):
    """Make AdGuard have exactly one enabled LIST_NAME list at `url`. True if changed."""
    ours = [f for f in filters if f.get("name") == LIST_NAME or url_base(f.get("url", "")) == url_base(url)]
    for f in ours[1:]:  # duplicates, e.g. added by hand
        agh("/filtering/remove_url", {"url": f["url"], "whitelist": False})
    if not ours:
        agh("/filtering/add_url", {"name": LIST_NAME, "url": url, "whitelist": False})
        return True
    f = ours[0]
    if f["url"] != url or not f.get("enabled") or f.get("name") != LIST_NAME:
        agh("/filtering/set_url", {"url": f["url"], "whitelist": False,
                                   "data": {"name": LIST_NAME, "url": url, "enabled": True}})
        return True
    return len(ours) > 1


def router_exec(cmd, args):
    """Run a command on the OpenWrt router through ubus file.exec -> (code, stdout, stderr)."""
    r = ubus("file", "exec", {"command": cmd, "params": args})
    return r.get("code", 0), r.get("stdout", ""), r.get("stderr", "")


def drop_connections(p, ids):
    """Once AdGuard blocks the profile, delete its devices' connections from the
    router's connection tracking, so apps have to reconnect (and look up DNS again)."""
    singles = []
    for c in ids:
        net = ipaddress.ip_network(c, strict=False)
        if net.num_addresses == 1:
            singles.append(str(net.network_address))
    if not singles or not p["sites"]:
        return
    try:
        # AdGuard rebuilds its filters in the background: wait until the block is live,
        # otherwise the apps reconnect before it is.
        for _ in range(30):
            r = agh(f"/filtering/check_host?name={urlparse.quote(p['sites'][0])}"
                    f"&client={urlparse.quote(singles[0])}") or {}
            if str(r.get("reason", "")).startswith("FilteredBlack"):
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"AdGuard did not block {p['sites'][0]} for {singles[0]} within 30s")
        total = 0
        for ip in singles:
            fam = ["-f", "ipv6"] if ":" in ip else []
            code, out, err = router_exec("/usr/sbin/conntrack", fam + ["-D", "-s", ip])
            m = re.search(r"(\d+) flow entries", err + out)
            if code and not m:  # "0 flow entries" also exits 1
                raise RuntimeError((err or out).strip() or f"conntrack exited with {code}")
            total += int(m.group(1)) if m else 0
        with lock:
            event(True, f"{p['name']}: dropped {total} open connections of "
                        f"{len(singles)} address{'es' if len(singles) > 1 else ''}")
    except Exception as e:  # noqa: BLE001
        with lock:
            event(False, f"{p['name']}: could not drop connections: {type(e).__name__}: {e}")


def reconcile():
    """Make AdGuard block exactly the rules of blocked profiles: in this app's
    filter list when FILTER_URL is set, otherwise in the user rules, out of the
    rules this app owns. User rules the app does not own are kept.
    Self-heals manual edits and, at startup, anything that drifted while stopped."""
    global last_apply, recovering, startup, applied
    try:
        st = agh("/filtering/status")
        current, filters = st.get("user_rules") or [], st.get("filters") or []
        with lock:
            if recovering:
                listed = {i for f in filters if f.get("name") == LIST_NAME
                          for i in urlparse.parse_qs(urlparse.urlsplit(f.get("url", "")).query)
                          .get("b", [""])[0].split(",") if i}
                adopt(current, listed)
                recovering = False
            blocked = [p for p in profiles if rt["blocked"].get(p["id"])]
            desired = list(dict.fromkeys(r for p in blocked for r in rules_for(p)))
            # Also treat any rule a profile could produce as ours, so rules
            # survive a lost state.json without becoming orphans.
            owned = set(rt["owned_rules"]) | {r for p in profiles for r in rules_for(p)}
            body = list_body(blocked) if FILTER_URL else ""
        # List first, then the custom rules: moving to the list never leaves a gap.
        list_changed = FILTER_URL and sync_list(filters, list_url(body, blocked))
        in_rules = [] if FILTER_URL else desired
        keep = [r for r in current if r not in owned and r not in in_rules]
        new = keep + in_rules
        changed = new != current
        if changed:
            agh("/filtering/set_rules", {"rules": new})
        if not FILTER_URL:  # back from list mode: the old list would keep blocking
            for f in filters:
                if f.get("name") == LIST_NAME:
                    agh("/filtering/remove_url", {"url": f["url"], "whitelist": False})
                    changed = True
        with lock:
            if rt["owned_rules"] != in_rules:
                rt["owned_rules"] = in_rules
                save_state()
            now_blocked = {p["id"] for p in blocked}
            # Newly blocked since the last sync (not at startup): drop their connections.
            drops = [(p, resolve(p)[0]) for p in blocked if applied is not None
                     and p["id"] not in applied and p.get("drop_connections") and OPENWRT_URL]
            applied = now_blocked
        for p, ids in drops:
            threading.Thread(target=drop_connections, args=(p, ids), daemon=True).start()
        changed = changed or list_changed
        if changed or startup or not (last_apply and last_apply["ok"]):
            added = len(set(in_rules) - set(current))
            removed = len(set(current) - set(new))
            with lock:
                if FILTER_URL:
                    msg = (f"AdGuard filter list {'updated' if list_changed else 'in sync'}, "
                           f"{len(desired)} rules active"
                           + (f"; {removed} old custom rules removed" if removed else ""))
                else:
                    msg = f"AdGuard rules: {added} added, {removed} removed, {len(desired)} active"
                last_apply = event(True, msg)
                if startup:
                    blocked = [p["name"] for p in profiles if rt["blocked"].get(p["id"])]
                    event(True, f"Startup check: {len(profiles)} profiles, blocked: "
                                f"{', '.join(blocked) or 'none'}; AdGuard "
                                f"{'corrected' if changed else 'already in sync'}")
                    startup = False
    except Exception as e:  # noqa: BLE001
        msg = f"AdGuard update failed: {type(e).__name__}: {e}"
        with lock:
            if not last_apply or last_apply["message"] != msg:
                last_apply = event(False, msg)


# ---------- main loop ----------
def tick():
    now = datetime.now()
    with lock:
        last = datetime.fromisoformat(rt["checked_at"]) if rt["checked_at"] else None
        for p in profiles:
            pid = p["id"]
            if not scheduled(p):
                rt["in_window"].pop(pid, None)
                continue
            iw = in_window(p, now)
            # A window can open and close entirely while the app is stopped;
            # the in-window flag alone would miss that, the boundary check doesn't.
            nc = next_change(p, last) if last else None
            missed = nc is not None and nc <= now and rt["in_window"].get(pid) == iw
            if rt["in_window"].get(pid) != iw or missed:  # window edge: schedule takes over
                rt["in_window"][pid] = iw
                rt["blocked"][pid], rt["source"][pid] = iw, "schedule"
                event(True, f"{p['name']}: {'blocked' if iw else 'allowed'} by schedule"
                            f"{' (edge missed while stopped)' if missed else ''}")
        rt["checked_at"] = ts(now)
        save_state()
        need_hosts = OPENWRT_URL and any(is_mac(c) for p in profiles for c in p["clients"])
    if need_hosts:
        refresh_hosts()
        with lock:
            if hosts["map"] and rt["mac_ips"] != hosts["map"]:
                rt["mac_ips"] = dict(hosts["map"])
                save_state()
    reconcile()


def worker():
    while not stop:
        wake.clear()
        tick()
        wake.wait(POLL_SECONDS)
    # Rules stay in AdGuard on purpose: stopping the app must not lift a block.
    log("stopped")


# ---------- devices (on demand) ----------
devices = {"list": [], "time": None, "errors": [], "static": []}


def fetch_devices():
    """IP/hostname/MAC list from AdGuard's known clients plus, when configured,
    OpenWrt host hints. Runs only when the Devices page asks for a refresh."""
    found, errors = {}, []

    def add(ip, hostname="", mac="", source=""):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return
        if a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified:
            return
        d = found.setdefault(ip, {"ip": ip, "hostname": "", "mac": "", "sources": []})
        d["hostname"] = d["hostname"] or hostname or ""
        d["mac"] = d["mac"] or mac
        if source and source not in d["sources"]:
            d["sources"].append(source)

    if OPENWRT_URL:  # first, so router hostnames win over rDNS names
        try:
            for mac, h in host_hints().items():
                for ip in h.get("ipaddrs", []) + h.get("ip6addrs", []):
                    add(ip, h.get("name", ""), mac.lower(), "OpenWrt")
        except Exception as e:  # noqa: BLE001
            errors.append(f"OpenWrt: {type(e).__name__}: {e}")
        try:
            static = static_hosts()
        except Exception as e:  # noqa: BLE001
            static = None
            errors.append(f"OpenWrt DHCP: {type(e).__name__}: {e}")
    try:
        res = agh("/clients") or {}
        for c in res.get("clients") or []:  # persistent clients
            for i in c.get("ids", []):
                add(i, c.get("name", ""), source="AdGuard client")
        for c in res.get("auto_clients") or []:
            add(c.get("ip", ""), c.get("name", ""), source=f"AdGuard {c.get('source') or 'auto'}")
    except Exception as e:  # noqa: BLE001
        errors.append(f"AdGuard: {type(e).__name__}: {e}")

    def key(d):
        a = ipaddress.ip_address(d["ip"])
        return a.version, int(a)
    with lock:
        if found or not devices["list"]:  # keep the last good list if everything failed
            devices["list"] = sorted(found.values(), key=key)
        if OPENWRT_URL and static is not None:
            devices["static"] = static
        devices["time"], devices["errors"] = datetime.now(), errors


def used_by(d):
    """Names of profiles that list this device by IP, CIDR or MAC."""
    a = ipaddress.ip_address(d["ip"])
    names = []
    for p in profiles:
        for c in p["clients"]:
            if c == d["mac"] if is_mac(c) else a in ipaddress.ip_network(c, strict=False):
                names.append(p["name"])
                break
    return names


def devices_json():
    with lock:
        by_mac = {m: h for h in devices["static"] for m in h["macs"]}

        def static(d):
            h = by_mac.get(d["mac"])
            return {"name": h["name"], "ip": h["ip"]} if h else None
        return {"devices": [{**d, "profiles": used_by(d), "static": static(d)}
                            for d in devices["list"]],
                "static_hosts": [{"name": h["name"], "mac": " ".join(h["macs"]), "ip": h["ip"]}
                                 for h in devices["static"]],
                "time": ts(devices["time"]), "errors": devices["errors"],
                "openwrt": bool(OPENWRT_URL)}


def named_json():
    """Named devices (router dhcp hosts) for the profile editor. Read live from
    the router, so names set on the Devices page show up without a refresh."""
    error = None
    if OPENWRT_URL:
        try:
            static = static_hosts()
            with lock:
                devices["static"] = static
        except Exception as e:  # noqa: BLE001 (fall back to the last good list)
            error = f"OpenWrt DHCP: {type(e).__name__}: {e}"
    with lock:
        named = [{"name": h["name"], "macs": h["macs"], "ip": h["ip"]}
                 for h in devices["static"] if h["name"] and h["macs"]]
    return {"named": sorted(named, key=lambda h: h["name"].lower()),
            "openwrt": bool(OPENWRT_URL), "error": error}


# ---------- web ----------
# Shared page shell: {title}, {nav} and {body} are filled in by page().
SHELL = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Parental Control</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#6b7280;--line:#e5e7eb;--red:#c62828;--green:#2e7d32;--blue:#1565c0;--off:#c7ccd4}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#1b2027;--fg:#e6e9ee;--mut:#9aa3af;--line:#2b323c;--red:#ef5350;--green:#66bb6a;--blue:#64b5f6;--off:#3a424d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:16px}
nav{display:flex;gap:4px;flex-wrap:wrap;margin-bottom:14px;border-bottom:1px solid var(--line)}
nav a{padding:8px 12px;color:var(--mut);text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-1px}
nav a.on{color:var(--fg);border-color:var(--blue);font-weight:600}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:14px}
.tiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:14px}.tiles>.card{margin:0}.tiles>.card>.row.sp{flex-wrap:nowrap;align-items:flex-start}
@media (max-width:900px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}}@media (max-width:600px){.tiles{grid-template-columns:1fr}}
h1{font-size:20px;margin:4px 0 14px}h2{font-size:15px;margin:0 0 10px;color:var(--mut);font-weight:600}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.sp{justify-content:space-between}
.pname{font-size:20px;font-weight:700}.blocked{color:var(--red)}.allowed{color:var(--green)}
.st{font-weight:600}
table{width:100%;border-collapse:collapse;margin-top:10px}td,th{padding:4px 0;vertical-align:top;border-bottom:1px solid var(--line);text-align:left}
.kv td:first-child{color:var(--mut);width:30%;padding-right:8px}
.grid td,.grid th{padding:6px 10px 6px 0;white-space:nowrap}.grid th{color:var(--mut);font-size:13px;font-weight:600}
.grid th[data-k]{cursor:pointer;user-select:none}.grid th[data-k]:hover,.grid th.on{color:var(--fg)}
.scroll{overflow-x:auto}
.sw{position:relative;display:inline-block;width:56px;height:32px;flex:none}.sw input{opacity:0;width:0;height:0}
.sw span{position:absolute;inset:0;background:var(--off);border-radius:32px;cursor:pointer;transition:.2s}
.sw span:before{content:"";position:absolute;width:26px;height:26px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s}
.sw input:checked+span{background:var(--red)}.sw input:checked+span:before{transform:translateX(24px)}
input,textarea{padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
textarea{width:100%;min-height:70px}input[type=text],input[type=search]{width:100%}
button{padding:8px 14px;border:0;border-radius:6px;color:#fff;background:var(--blue);font-size:15px;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
button.lnk{background:none;color:var(--blue);padding:4px 0}button.del{background:var(--red)}button.gr{background:var(--mut)}
.ok{color:var(--green)}.err{color:var(--red)}.mut{color:var(--mut);font-size:13px}
code{font-size:13px;word-break:break-all}label.f{display:block;margin:10px 0 4px;color:var(--mut);font-size:13px}
.picks{display:flex;flex-wrap:wrap;gap:4px 14px;max-height:180px;overflow-y:auto}.picks label{white-space:nowrap}
.win{border:1px solid var(--line);border-radius:8px;padding:8px;margin-bottom:8px}.win label{margin-right:6px;white-space:nowrap}
dialog{border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--fg);width:min(560px,94vw)}
</style></head><body><main>
<nav>{nav}</nav>
{body}
</main><script>
const $=id=>document.getElementById(id);
const fmt=s=>s?new Date(s).toLocaleString([], {weekday:'short',hour:'2-digit',minute:'2-digit'}):'-';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function la(a){return a?`<span class="${a.ok?'ok':'err'}">${a.ok?'OK':'ERROR'}</span> ${fmt(a.time)} <span class="mut">${esc(a.message)}</span>`:'-'}
async function call(method,path,body){const r=await fetch(path,{method,headers:{'Content-Type':'application/json'},body:body&&JSON.stringify(body)});
 if(!r.ok)throw new Error(await r.text());return r.json()}
{script}
</script></body></html>"""

# Links are relative so the pages also work behind a reverse proxy on a subpath.
PAGES = [("./", "Profiles"), ("devices", "Devices"), ("history", "History")]


def page(active, body, script):
    nav = "".join(f'<a href="{href}"{" class=on" if name == active else ""}>{name}</a>'
                  for href, name in PAGES)
    return (SHELL.replace("{title}", active).replace("{nav}", nav)
            .replace("{body}", body).replace("{script}", script))


PROFILES_PAGE = page("Profiles", """
<div class="row sp"><h1>Profiles</h1><button onclick="edit()">Add profile</button></div>
<div id="profiles" class="tiles"></div>
<div class="card"><h2>AdGuard</h2><table class="kv" id="sys"></table></div>
<dialog id="dlg"><form id="frm" onsubmit="save(event)">
<h2 id="dtitle"></h2>
<label class="f">Name</label><input type="text" id="f_name" required>
<label class="f">Named devices (name them on the Devices page)</label><div id="f_named" class="picks"></div>
<label class="f">Other devices: IP, CIDR or MAC, one per line</label><textarea id="f_clients"></textarea>
<label class="f">Blocked sites, one per line (subdomains included)</label><textarea id="f_sites"></textarea>
<label class="f"><input type="checkbox" id="f_sched"> Block automatically during these time windows</label>
<div id="f_wins"></div><button type="button" class="lnk" onclick="addWin()">+ Add time window</button>
<label class="f"><input type="checkbox" id="f_drop"> Drop open connections when blocked</label>
<div class="mut" id="f_drop_note">The router cuts the devices' current connections as soon as the block is live, so apps must reconnect. Otherwise running apps stop when their cached DNS answer expires (see AdGuard's maximum TTL setting).</div>
<details id="f_rules" style="margin-top:10px"><summary class="mut">AdGuard rules</summary><div id="f_rtext"></div></details>
<div id="ferr" class="err"></div>
<div class="row sp" style="margin-top:12px"><button type="button" class="del" id="bdel" onclick="del()">Delete</button>
<div class="row"><button type="button" class="gr" onclick="dlg.close()">Cancel</button><button>Save</button></div></div>
</form></dialog>""", r"""
const DAYS=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];let S=null,cur=null;const dlg=$('dlg');
let N={named:[]},byMac={};  // named devices (router dhcp hosts), by lowercase MAC
async function loadNamed(){let n;try{n=await (await fetch('api/devices/named')).json()}catch(e){return}
 const cl=dlg.open&&formClients();N=n;byMac={};N.named.forEach(h=>h.macs.forEach(m=>byMac[m]=h));
 if(cl)fillDevices(cl);if(S)load()}
// Named devices are checkboxes (saved as their MACs); everything else stays in the textarea.
function formClients(){const named=[...document.querySelectorAll('#f_named input:checked')].flatMap(c=>c.value.split(' '));
 return [...new Set([...named,...lines($('f_clients').value).map(c=>is_mac(c)?c.toLowerCase().replace(/-/g,':'):c)])]}
const is_mac=c=>/^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(c);
function fillDevices(clients){$('f_clients').value=clients.filter(c=>!byMac[c]).join('\n');picks(clients)}
function picks(clients){const named=N.named;
 if(!named.length){$('f_named').innerHTML='<span class="mut">'+(N.error?'<span class="err">'+esc(N.error)+'</span>':
  N.openwrt?'No named devices yet.':'Needs OPENWRT_URL in .env.')+'</span>';return}
 $('f_named').innerHTML=named.map((h,i)=>{const on=h.macs.some(m=>clients.includes(m));
  const other=S.profiles.filter(p=>p.id!==(cur&&cur.id)&&h.macs.some(m=>p.clients.includes(m))).map(p=>p.name);
  return `<label title="${esc(h.macs.join(' ').toUpperCase())}"><input type="checkbox" value="${esc(h.macs.join(' '))}" ${on?'checked':''}> ${esc(h.name)}`+
   (other.length?` <span class="mut">(${esc(other.join(', '))})</span>`:'')+'</label>'}).join('')}
const days=d=>d.length===7?'Every day':d.map(i=>DAYS[i]).join(', ');
function wins(p){const w=p.schedule.windows;if(!p.schedule.enabled)return '<span class="mut">off</span>';
 return w.length?w.map(x=>`${days(x.days)} ${x.start}&ndash;${x.end}`).join('<br>'):'<span class="mut">no windows</span>'}
// Tiles show names only: a MAC by its router name, an IP by the named device with that fixed IP.
// Anything else is counted as unnamed; hovering shows the addresses.
function dev(p){if(!p.clients.length)return '<span class="err">none: nothing will be blocked</span>';
 const named=[],other=[];
 p.clients.forEach(c=>{const h=byMac[c]||N.named.find(x=>x.ip&&x.ip===c),r=p.mac_ips[c];
  if(!h)other.push(c);else if(!named.some(x=>x.includes('>'+esc(h.name)+'<')))
   named.push(r&&!r.length?`<span class="err" title="not on the network now">${esc(h.name)}</span>`:`<span>${esc(h.name)}</span>`)});
 if(other.length)named.push(`<span class="mut" title="${esc(other.join(', '))}">${other.length} unnamed</span>`);
 return named.join(', ')}
function card(p){const b=p.blocked;
 return `<div class="card"><div class="row sp"><div><div class="pname">${esc(p.name)}</div>
 <div><span class="st ${b?'blocked':'allowed'}">${b?'Blocked':'Allowed'}</span> <span class="mut">${p.source?'&middot; '+p.source:''}${p.next_change?' &middot; schedule switches '+fmt(p.next_change):''}</span></div></div>
 <label class="sw" title="Block"><input type="checkbox" ${b?'checked':''} onchange="toggle('${p.id}',this.checked)"><span></span></label></div>
 <table class="kv"><tr><td>Devices</td><td>${dev(p)}</td></tr><tr><td>Sites</td><td>${esc(p.sites.join(', '))||'<span class="err">none</span>'}</td></tr>
 <tr><td>Schedule</td><td>${wins(p)}</td></tr></table>
 <button class="lnk" onclick="edit('${p.id}')">Edit</button></div>`}
async function load(){
 try{S=await (await fetch('api/status')).json()}catch(e){return}
 $('profiles').innerHTML=S.profiles.map(card).join('')||'<div class="card mut">No profiles yet.</div>';
 $('sys').innerHTML=[['AdGuard URL',esc(S.agh_url)],['Rules in',S.filter_url?'filter list <code>'+esc(S.filter_url)+'</code>':'custom rules (FILTER_URL not set)'],['Last update',la(S.last_apply)],
  ['MAC lookup',S.openwrt?(S.hosts_error?'<span class="err">'+esc(S.hosts_error)+'</span>':'via OpenWrt, '+(S.hosts_time?'updated '+fmt(S.hosts_time):'not needed yet')):'off (OPENWRT_URL not set)']]
  .map(([k,v])=>`<tr><td>${k}</td><td>${v}</td></tr>`).join('');
}
async function toggle(id,blocked){try{await call('POST','api/profiles/'+id+'/block',{blocked})}catch(e){alert(e.message)}setTimeout(load,1000)}
function addWin(w){w=w||{days:[0,1,2,3,4],start:'21:00',end:'07:00'};const d=document.createElement('div');d.className='win';
 d.innerHTML=DAYS.map((n,i)=>`<label><input type="checkbox" value="${i}" ${w.days.includes(i)?'checked':''}>${n}</label>`).join('')+
 `<div class="row" style="margin-top:6px"><input type="time" class="s" value="${w.start}" required> to <input type="time" class="e" value="${w.end}" required>
 <button type="button" class="lnk" onclick="this.closest('.win').remove()">remove</button></div>`;$('f_wins').appendChild(d)}
function edit(id){cur=id?S.profiles.find(p=>p.id===id):null;const p=cur||{name:'',clients:[],sites:[],schedule:{enabled:false,windows:[]}};
 $('dtitle').textContent=cur?'Edit '+p.name:'Add profile';$('f_name').value=p.name;fillDevices(p.clients);
 $('f_sites').value=p.sites.join('\n');$('f_sched').checked=p.schedule.enabled;
 $('f_drop').checked=!!p.drop_connections;$('f_drop').disabled=!S.openwrt;if(!S.openwrt)$('f_drop_note').textContent='Needs OPENWRT_URL in .env.';$('f_wins').innerHTML='';p.schedule.windows.forEach(addWin);
 $('f_rules').hidden=!cur;$('f_rules').open=false;if(cur)$('f_rtext').innerHTML=(cur.blocked?'<div class="mut">active now (blocked)</div>':'<div class="mut">added when blocked</div>')+
  (cur.rules.map(r=>'<code>'+esc(r)+'</code>').join('<br>')||'<span class="err">no rules (no resolved devices)</span>');
 $('bdel').hidden=!cur;$('ferr').textContent='';dlg.showModal();loadNamed()}
const lines=v=>v.split(/[\s,]+/).filter(Boolean);
async function save(ev){ev.preventDefault();
 const body={name:$('f_name').value,clients:formClients(),sites:lines($('f_sites').value),
  drop_connections:$('f_drop').checked,schedule:{enabled:$('f_sched').checked,windows:[...document.querySelectorAll('#f_wins .win')].map(w=>({
   days:[...w.querySelectorAll('input[type=checkbox]:checked')].map(c=>+c.value),start:w.querySelector('.s').value,end:w.querySelector('.e').value}))}};
 try{await call(cur?'PUT':'POST','api/profiles'+(cur?'/'+cur.id:''),body);dlg.close();load()}catch(e){$('ferr').textContent=e.message}}
async function del(){if(!confirm('Delete '+cur.name+'? Its rules are removed from AdGuard.'))return;
 try{await call('DELETE','api/profiles/'+cur.id);dlg.close();load()}catch(e){$('ferr').textContent=e.message}}
load();loadNamed();setInterval(load,5000);""")

DEVICES_PAGE = page("Devices", """
<div class="row sp"><h1>Devices</h1><button id="refresh" onclick="refresh()">Refresh from router</button></div>
<div class="card"><div class="row sp"><div id="meta" class="mut"></div></div>
<div id="errs" class="err"></div><div id="note" class="ok"></div>
<input type="search" id="q" placeholder="Filter by name, IP, MAC or profile" oninput="render()" style="margin-top:10px">
<div class="scroll"><table class="grid"><thead id="hdr"><tr><th data-k="name">Name</th><th data-k="ip">IP</th><th data-k="mac">MAC</th><th data-k="profile">Profile</th><th data-k="source">Source</th><th></th></tr></thead>
<tbody id="devs"></tbody></table></div></div>""", r"""
let D=null,E=null;  // E: device being edited {mac, move}
let SK='ip',SD=1;  // sort column and direction (1 asc, -1 desc); the server sends devices in IP order
const KEY={name:d=>d.static?d.static.name:d.hostname,ip:d=>d.i,mac:d=>d.mac,
 profile:d=>d.profiles.join(', '),source:d=>d.sources.join(', ')};
function cmp(a,b){const x=KEY[SK](a),y=KEY[SK](b);
 if(SK==='ip')return SD*(x-y);
 if(!x||!y)return !x-!y||a.i-b.i;  // blanks last in both directions
 return SD*String(x).localeCompare(String(y),undefined,{numeric:true,sensitivity:'base'})||a.i-b.i}
function sortBy(k){if(SK===k)SD=-SD;else{SK=k;SD=1}render()}
$('hdr').onclick=e=>{const k=e.target.closest('th')?.dataset.k;if(k)sortBy(k)};
function nm(d){const s=d.static;
 if(s)return '<b>'+esc(s.name)+'</b>'+(s.ip?' <span class="mut">&middot; fixed '+esc(s.ip)+'</span>':'');
 return d.hostname?'<span class="mut">'+esc(d.hostname)+'</span>':'<span class="mut">unknown</span>'}
function editor(d){const s=d.static,v=s?s.name:d.hostname.replace(/\.lan$/,'');
 return `<tr class="ed"><td colspan=6><div class="row"><code>${esc(d.mac)}</code><span class="mut">router name for this device</span></div>
 <div class="row" style="margin-top:6px"><input type="text" id="e_name" value="${esc(v)}" placeholder="name" style="width:200px" oninput="unmove()">
 <input type="text" id="e_ip" value="${esc(s?s.ip:'')}" placeholder="fixed IP (optional)" style="width:170px">
 <button id="e_save" onclick="saveDev()">${E.move?'Move name here':'Save'}</button><button class="gr" onclick="cancelDev()">Cancel</button>
 ${s?'<button class="del" onclick="removeDev()">Remove name</button>':''}</div><div id="e_msg" class="err"></div></td></tr>`}
function render(){if(!D)return;const q=$('q').value.trim().toLowerCase();
 const rows=D.devices.filter(d=>!q||[d.hostname,d.static?d.static.name:'',d.ip,d.mac,d.profiles.join(' ')].join(' ').toLowerCase().includes(q)).sort(cmp);
 document.querySelectorAll('#hdr th[data-k]').forEach(th=>{const on=th.dataset.k===SK;th.classList.toggle('on',on);
  th.textContent=th.textContent.replace(/ [▲▼]$/,'')+(on?(SD>0?' ▲':' ▼'):'')});
 $('devs').innerHTML=rows.map(d=>`<tr><td>${nm(d)}</td><td><code>${esc(d.ip)}</code></td>
  <td>${d.mac?'<code>'+esc(d.mac)+'</code>':'<span class="mut">-</span>'}</td><td>${esc(d.profiles.join(', '))}</td>
  <td class="mut">${esc(d.sources.join(', '))}</td><td>${d.mac&&D.openwrt&&!(E&&E.mac===d.mac)?`<button class="lnk" onclick="editDev('${esc(d.mac)}')">Edit</button>`:''}</td></tr>`+
  (E&&E.mac===d.mac&&E.ip===d.ip?editor(d):'')).join('')||'<tr><td colspan=6 class="mut">'+(D.time?'no matches':'Not fetched yet. Click Refresh.')+'</td></tr>'}
function show(d){d.devices.forEach((x,i)=>x.i=i);D=d;$('meta').textContent=(d.time?d.devices.length+' devices, fetched '+fmt(d.time):'Not fetched yet')+
  (d.openwrt?'':' · names and MAC addresses need OPENWRT_URL in .env');$('errs').innerHTML=d.errors.map(esc).join('<br>');render()}
function editDev(mac){const d=D.devices.find(x=>x.mac===mac);E={mac,ip:d.ip,move:false};$('note').textContent='';render();$('e_name').focus()}
function cancelDev(){E=null;render()}
async function devCall(method,body){const b=$('e_save');b.disabled=true;
 try{show(await call(method,'api/devices/'+encodeURIComponent(E.mac),body));E=null;
  $('note').textContent=(body?'Saved':'Removed')+'. Takes effect when the device renews its DHCP lease or reconnects.';render()}
 catch(e){b.disabled=false;$('e_msg').textContent=e.message;
  if(/ is set for /.test(e.message)){E.move=true;b.textContent='Move name here'}}}
function unmove(){if(E.move){E.move=false;$('e_save').textContent='Save';$('e_msg').textContent=''}}
function saveDev(){const name=$('e_name').value.trim(),ip=$('e_ip').value.trim();
 const other=D.static_hosts.find(h=>h.name.toLowerCase()===name.toLowerCase()&&!h.mac.split(' ').includes(E.mac));
 if(other&&!E.move){E.move=true;const n=$('e_name').value,i=$('e_ip').value;render();$('e_name').value=n;$('e_ip').value=i;
  $('e_msg').textContent=`'${other.name}' is set for ${other.mac.toUpperCase()}; saving moves it to this device`;return}
 devCall('PUT',{name,ip,move:E.move})}
function removeDev(){devCall('DELETE')}
async function refresh(){const b=$('refresh');b.disabled=true;b.textContent='Refreshing...';
 try{show(await call('POST','api/devices/refresh'))}catch(e){$('errs').textContent=e.message}
 b.disabled=false;b.textContent='Refresh from router'}
fetch('api/devices').then(r=>r.json()).then(show);""")

HISTORY_PAGE = page("History", """
<h1>History</h1>
<div class="card"><h2>Last AdGuard update</h2><div id="last"></div></div>
<div class="card"><h2>Recent changes <span class="mut">(since the last restart, newest first)</span></h2><table id="hist"></table></div>""", r"""
async function load(){let H;try{H=await (await fetch('api/history')).json()}catch(e){return}
 $('last').innerHTML=la(H.last_apply);
 $('hist').innerHTML=H.history.map(la).map(x=>`<tr><td>${x}</td></tr>`).join('')||'<tr><td class="mut">none yet</td></tr>'}
load();setInterval(load,5000);""")


def status_json():
    now = datetime.now()
    with lock:
        out = []
        for p in profiles:
            pid = p["id"]
            ids, _ = resolve(p)
            out.append({**p, "blocked": bool(rt["blocked"].get(pid)), "source": rt["source"].get(pid),
                        "next_change": ts(next_change(p, now)) if scheduled(p) else None,
                        "mac_ips": {c: hosts["map"].get(c, []) for c in p["clients"] if is_mac(c)}
                        if OPENWRT_URL else {c: [] for c in p["clients"] if is_mac(c)},
                        "ids": ids, "rules": rules_for(p)})
        return {"profiles": out, "agh_url": AGH_URL, "last_apply": last_apply, "filter_url": FILTER_URL,
                "openwrt": bool(OPENWRT_URL),
                "hosts_time": ts(hosts["time"]), "hosts_error": hosts["error"]}


def history_json():
    with lock:
        return {"last_apply": last_apply, "history": list(history)}


def find(pid):
    return next((p for p in profiles if p["id"] == pid), None)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if FILTER_URL and urlparse.urlsplit(self.path).path == "/filter.txt":
            with lock:  # built live, so it is right even before the first sync
                if recovering:  # switch positions not known yet: AdGuard keeps its copy
                    return self._send(503, "starting", "text/plain")
                body = list_body([p for p in profiles if rt["blocked"].get(p["id"])])
            return self._send(200, body, "text/plain; charset=utf-8")
        html = {"/": PROFILES_PAGE, "/index.html": PROFILES_PAGE,
                "/devices": DEVICES_PAGE, "/history": HISTORY_PAGE}.get(self.path)
        api = {"/api/status": status_json, "/api/history": history_json,
               "/api/devices": devices_json, "/api/devices/named": named_json}.get(self.path)
        if html:
            self._send(200, html, "text/html; charset=utf-8")
        elif api:
            self._send(200, json.dumps(api()))
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        m = re.fullmatch(r"/api/profiles/([\w-]+)/block", self.path)
        if m:
            return self.block(m.group(1))
        if self.path == "/api/profiles":
            return self.upsert(None)
        if self.path == "/api/devices/refresh":  # queries the router; only on click
            fetch_devices()
            return self._send(200, json.dumps(devices_json()))
        self._send(404, "not found", "text/plain")

    def do_PUT(self):
        m = re.fullmatch(r"/api/devices/([\w:%-]+)", self.path)
        if m:
            return self.device(urlparse.unquote(m.group(1)), self._body)
        m = re.fullmatch(r"/api/profiles/([\w-]+)", self.path)
        if not m:
            return self._send(404, "not found", "text/plain")
        self.upsert(m.group(1))

    def do_DELETE(self):
        m = re.fullmatch(r"/api/devices/([\w:%-]+)", self.path)
        if m:
            return self.device(urlparse.unquote(m.group(1)), None)
        m = re.fullmatch(r"/api/profiles/([\w-]+)", self.path)
        with lock:
            p = m and find(m.group(1))
            if not p:
                return self._send(404, "no such profile", "text/plain")
            profiles.remove(p)
            for k in ("blocked", "source", "in_window"):
                rt[k].pop(p["id"], None)
            save_profiles()
            save_state()
            event(True, f"{p['name']}: profile deleted")
        wake.set()
        self._send(200, json.dumps({"ok": True}))

    def device(self, mac, body):
        """Set (body given) or remove (body None) a device's router name."""
        if not OPENWRT_URL:
            return self._send(400, "OPENWRT_URL is not set in .env", "text/plain")
        try:
            if body:
                b = body()
                ip = (b.get("ip") or "").strip()
                set_host(b.get("name", ""), mac, ip, bool(b.get("move")))
                msg = f"Device name: {b['name'].strip()} \u2192 {mac.upper()}{', ' + ip if ip else ''}"
            else:
                n = remove_host(mac)
                msg = f"Device name removed: {mac.upper()}" if n else None
        except ValueError as e:
            return self._send(400, str(e), "text/plain")
        except LookupError as e:
            return self._send(409, str(e), "text/plain")
        except Exception as e:  # noqa: BLE001 (router unreachable, ubus error)
            with lock:
                event(False, f"Device name for {mac.upper()} failed: {type(e).__name__}: {e}")
            return self._send(502, f"Router: {type(e).__name__}: {e}", "text/plain")
        if msg:
            with lock:
                event(True, msg)
        fetch_devices()
        self._send(200, json.dumps(devices_json()))

    def block(self, pid):
        try:
            blocked = self._body()["blocked"]
            if not isinstance(blocked, bool):
                raise ValueError("blocked must be true or false")
        except Exception as e:  # noqa: BLE001
            return self._send(400, str(e), "text/plain")
        with lock:
            p = find(pid)
            if not p:
                return self._send(404, "no such profile", "text/plain")
            rt["blocked"][pid], rt["source"][pid] = blocked, "manual"
            save_state()
            event(True, f"{p['name']}: {'blocked' if blocked else 'allowed'} manually")
        wake.set()
        self._send(200, json.dumps({"ok": True}))

    def upsert(self, pid):
        try:
            body = self._body()
            with lock:
                old = find(pid) if pid else None
                if pid and not old:
                    return self._send(404, "no such profile", "text/plain")
                new = validate_profile(body, pid)
                if not pid:
                    base, n = new["id"], 2
                    while find(new["id"]):
                        new["id"], n = f"{base}-{n}", n + 1
        except Exception as e:  # noqa: BLE001
            return self._send(400, str(e), "text/plain")
        with lock:
            if old:
                if old["schedule"] != new["schedule"]:
                    rt["in_window"].pop(pid, None)  # re-evaluate the new schedule now
                profiles[profiles.index(old)] = new
            else:
                profiles.append(new)
            save_profiles()
            save_state()
            event(True, f"{new['name']}: profile {'updated' if old else 'added'}")
        wake.set()
        self._send(200, json.dumps(new))

    def log_message(self, *a):
        pass


def main():
    def shutdown(*_):
        global stop
        stop = True
        wake.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    load_data()
    srv = ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(f"web on :{WEB_PORT}, {len(profiles)} profiles, data in {DATA_DIR}")
    worker()
    srv.shutdown()


if __name__ == "__main__":
    main()
