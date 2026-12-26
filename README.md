# Parental Control for AdGuard Home

Blocks sites per profile (for example Kid 1, Kid 2, TV) through
[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome). Each profile has
devices, a list of blocked sites, a manual on/off switch and optional weekly time
windows ("block on school nights 21:00 to 07:00"). Everything is managed from a
small web page on port 9090.

> [!WARNING]
> The web page has **no login**. Anyone who can open it can unblock profiles and
> rename devices on your router. Keep it on your LAN and don't expose it to the
> internet without putting authentication in front of it. See [Security](#security).

## Demo

![Demo of the web page: naming a device, setting up and blocking a profile, the History page and the AdGuard list](docs/demo.gif)

In about a minute: load the devices from the router and give a laptop a friendly
name, set up the *Kid 1* profile (two named devices, three sites, a school-night
schedule, drop open connections), block it, check the History page, and open the
filter list AdGuard downloads. Recorded with made-up demo data.

## Features

- **Per-device blocking** with AdGuard `$client` rules: one profile can be blocked
  while the rest of the network is not.
- **Devices by IP, CIDR or MAC.** MACs are resolved to their current IPv4 and IPv6
  addresses through the OpenWrt router, so phones with changing IPs stay blocked.
- **Schedules** switch a profile at the window edges. A manual toggle overrides
  the schedule until the next edge.
- **One tidy filter list** in AdGuard (or, if you prefer, AdGuard custom rules).
  Rules you wrote yourself are never touched.
- **Devices page:** every device seen by the router and AdGuard, sortable, with
  the profiles that use it. Names (and optional fixed IPs) set here are saved on
  the router as DHCP static leases, and the profile editor lets you pick named
  devices with a checkbox.
- **Immediate effect:** optionally drops the devices' open connections on the
  router when a profile gets blocked, so running apps are cut off right away.
- **Safe across restarts:** blocks stay in AdGuard while the app is stopped, and
  schedule edges missed during downtime are caught up on start.

Single file ([app.py](app.py)), Python standard library only, runs on the stock
`python:3.12-alpine` image: no build step.

## Requirements

- AdGuard Home with its web API reachable from the app host (the app has been
  run against AdGuard Home 1.0.x). The AdGuard built into GL.iNet routers works
  too (`GLINET_URL`).
- Optional: an OpenWrt router with LuCI, for MAC addresses and device names.
  AdGuard only matches clients by MAC when it is the DHCP server, so with
  OpenWrt's dnsmasq doing DHCP the app looks the MACs up itself.
- Docker (or any Python 3.10+).

## Files

| Path | What | Container needs |
|---|---|---|
| `app.py` | the whole app | read |
| `.env` | AdGuard / OpenWrt URLs and passwords (copy from `.env.example`) | read |
| `docker-compose.yml` | the deployment (stock `python:3.12-alpine`, no build) | – |
| `tests/` | unit and API tests (`python3 -m unittest`), not needed to run the app | – |
| `data/profiles.json` | profiles, written by the web page | read (replaced via rename) |
| `data/state.json` | switch positions and the rules the app owns | read (replaced via rename) |
| `data/` (folder) | created on first start | **read + write + execute** |

The app saves by writing `*.tmp` and renaming it over the real file, so the
`data/` **folder** must be writable, not just the files.

## Configuration (`.env`)

```bash
cp .env.example .env
```

| Variable | Meaning |
|---|---|
| `AGH_URL` | AdGuard Home API, must end in `/control`, e.g. `http://192.168.1.1:3000/control` |
| `AGH_USER`, `AGH_PASS` | AdGuard login (the router login with `GLINET_URL`) |
| `GLINET_URL` | only for GL.iNet's built-in AdGuard, e.g. `http://192.168.8.1` |
| `OPENWRT_URL`, `OPENWRT_USER`, `OPENWRT_PASS` | LuCI login, e.g. `http://192.168.1.1` / `root`. Needed for MAC devices and device names; the user must be allowed to write the `dhcp` config |
| `FILTER_URL` | where AdGuard downloads the app's blocklist, e.g. `http://192.168.1.5:9090/filter.txt`. Empty = use AdGuard custom rules (see below) |
| `SITES` | blocked sites given to the default profiles on first start |

`TZ` (schedule times are local time), `WEB_PORT`, `DATA_DIR` and `POLL_SECONDS`
(default 30) can be set in `docker-compose.yml` or `.env`.

### Filter list or custom rules

With **`FILTER_URL` set**, the app adds one list, *Parental control
(adguard-toggle)*, to AdGuard → Filters → DNS blocklists, and serves it at
`/filter.txt` with a commented section per blocked profile:

```
! Kid 1: blocked
||youtube.com^$client=192.168.1.50|192.168.1.51
```

When something changes, the app bumps a version in the list URL, so AdGuard
downloads only this list again, right away. The address must be reachable
from AdGuard (an IP, a LAN hostname or a reverse proxy). On the first start in
this mode the app moves its rules out of the custom rules.

With **`FILTER_URL` empty**, the rules are written to AdGuard → Filters →
Custom filtering rules, next to your own rules. Switching back removes the list.

## Run

### Docker Compose

```bash
cp .env.example .env    # then edit it
docker compose up -d
docker compose logs -f adguard-toggle
```

Open `http://<host>:9090`. On first start the app creates `data/profiles.json`
with three empty profiles. Add devices and sites in the page.

### Without Docker

```bash
python3 app.py                                   # reads ./.env, writes ./data
ENV_FILE=/path/to/test.env DATA_DIR=/tmp/pc python3 app.py
```

### OpenMediaVault (compose plugin)

The container runs as **uid 1001, gid 100** (`user: "1001:100"` in
`docker-compose.yml`). If your OMV user has a different uid, check with
`id <user>` and change that line.

1. Copy `app.py`, `.env` and `docker-compose.yml` to a folder on a **local disk**,
   for example:

   ```bash
   APP=/srv/dev-disk-by-uuid-XXXX/appdata/parental-control
   ```

   Don't use an NFS/SMB share for `data/`: user and root mapping on network
   shares often blocks the writes.

2. Set ownership and permissions (as root on the OMV box):

   ```bash
   cd "$APP"
   mkdir -p data
   chown -R 1001:100 .                  # app user owns everything
   chmod 750 . data                     # folders: owner rwx, group rx
   chmod 640 app.py docker-compose.yml  # readable by owner and group
   chmod 600 .env                       # passwords: owner only
   chmod 640 data/*.json 2>/dev/null || true
   ```

   Check that the app user can read and write:

   ```bash
   sudo -u '#1001' -g '#100' sh -c 'cat .env >/dev/null && touch data/.w && rm data/.w && echo OK'
   ```

3. In OMV, go to **Services → Compose → Files → Add** and paste
   `docker-compose.yml`. Replace the relative paths with absolute ones, because the
   plugin keeps the compose file in its own folder:

   ```yaml
       volumes:
         - /srv/dev-disk-by-uuid-XXXX/appdata/parental-control:/app:ro
         - /srv/dev-disk-by-uuid-XXXX/appdata/parental-control/data:/app/data
         - /usr/share/zoneinfo:/usr/share/zoneinfo:ro
   ```

4. Save, then press **Up**. Open `http://<omv-ip>:9090`.

## Using it

- **Profiles:** each tile shows the switch, the devices by name (unnamed ones as
  a count; hover to see them), sites and schedule. **Edit** opens the profile:
  tick named devices, add other IPs, CIDRs or MACs, sites and time windows, and
  choose whether to *drop open connections when blocked* (see below). The
  AdGuard rules of the profile are under *AdGuard rules* in the dialog.
- **Devices:** click **Refresh from router** to load the list. Click a column
  header to sort. **Edit** on a row with a MAC sets the device's name and,
  optionally, a fixed IP on the router. If the name already belongs to another
  MAC (for example after a phone changed its private MAC), the page asks before
  moving it. **Remove name** deletes the entry. Names apply when the device
  renews its DHCP lease or reconnects.
- **History:** the latest changes and AdGuard updates since the last restart.

Device names are written the same way as this shell function would:

```sh
# delete hosts with the same MAC or name, then add one
uci add dhcp host; uci set ...name=<name> ...mac=<MAC>   # + ip=<ip> dns=1 with a fixed IP
uci commit dhcp                                          # dnsmasq reloads
```

## When a block takes effect

Blocking works through DNS: AdGuard refuses to look up the blocked sites for the
profile's devices. Devices that are already using a site have two ways around it
for a while:

1. **Open connections.** Apps such as YouTube or TikTok keep their connections
   open for minutes to hours and need no new lookup while they do.
2. **Cached DNS answers.** The phone, the browser and the apps reuse an answer
   until its TTL (time to live) runs out. That can be hours, depending on the site.

AdGuard itself is not the problem: it applies its filters before its own cache,
so a blocked site is refused from the moment the new rules are loaded.

The app gives you two ways to handle this.

### Option 1: drop open connections (per profile)

Tick **Drop open connections when blocked** in the profile. When the profile
switches to blocked (by the switch or by its schedule), the app:

1. waits until AdGuard really blocks the profile's first site for one of its
   devices (AdGuard reloads its filters in the background, up to 30 seconds),
2. deletes the connections of every device IP of the profile from the router's
   connection tracking: `conntrack -D -s <ip>` (with `-f ipv6` for IPv6),
3. writes the number of dropped connections to the History page.

The apps notice the broken connections and reconnect. When they look the site up
again, AdGuard blocks it. Other traffic of the device recovers on its own within
a second or two. Nothing happens on unblock, and nothing on an app restart.

Requirements and limits:

- `OPENWRT_URL` must be set, and the login must be allowed to run commands
  through ubus `file.exec` (`root` is).
- The router needs the `conntrack` tool: install the `conntrack` package
  (`apk add conntrack` on OpenWrt 25, `opkg install conntrack` before).
- Only single addresses are dropped (an IP, or the IPs a MAC resolves to), not
  CIDR ranges.
- An app that reconnects to a cached address still gets through until that
  answer expires. Option 2 bounds how long that can be.

### Option 2: short DNS cache times (AdGuard setting, all devices)

Without dropping connections, a running app stops working when its cached answer
expires and it looks the site up again. Cap that time in AdGuard, under
**Settings → DNS settings → DNS cache configuration**:

| Setting | Recommended | Why |
|---|---|---|
| **Override maximum TTL** (`cache_ttl_max`) | `300` | AdGuard gives devices answers that expire within 5 minutes, so a block reaches running apps within about 5 minutes. `0` keeps the sites' own TTLs, which can be hours. |
| **Override minimum TTL** (`cache_ttl_min`) | `0` | A minimum would make answers live longer. |
| **Enable cache** | on | The TTL overrides are part of the cache settings. |

Under **Settings → DNS settings → DNS server configuration**:

| Setting | Recommended | Why |
|---|---|---|
| **Blocked response TTL** (`blocked_response_ttl`) | `10` (default) | How long devices remember a *blocked* answer, so an unblock works within seconds. Keep it low. |
| **Blocking mode** | Default | Any mode works. Default answers with 0.0.0.0 / `::` for these rules. |

The cost of a 5-minute TTL is a few more DNS lookups, which AdGuard answers from
its own cache, so browsing does not get slower.

Use both options together for the quickest and most reliable result: option 1
cuts running apps off right away, option 2 makes sure nothing cached lasts more
than a few minutes.

### Devices that skip AdGuard

A device that uses its own encrypted DNS (DNS-over-HTTPS in a browser, Private
DNS on Android, iCloud Private Relay) never asks AdGuard. To prevent that:

- add the custom rule `||use-application-dns.net^`, which tells Firefox to turn
  its built-in DNS-over-HTTPS off,
- block `mask.icloud.com` and `mask-h2.icloud.com` (iCloud Private Relay),
- add a DoH/VPN bypass blocklist, such as *HaGeZi's DoH/VPN/TOR/Proxy Bypass*,
  under Filters → DNS blocklists,
- on Android, set Private DNS to *Off* or *Automatic* on the child's phone.

## API

| Method and path | Body / result |
|---|---|
| `GET api/status` | profiles with switch state, resolved IPs and rules |
| `POST api/profiles` | `{name, clients, sites, drop_connections, schedule: {enabled, windows: [{days: [0=Mon..6=Sun], start, end}]}}` |
| `PUT` / `DELETE api/profiles/<id>` | same body / – |
| `POST api/profiles/<id>/block` | `{"blocked": true}` |
| `GET api/devices`, `POST api/devices/refresh` | device list (refresh queries the router) |
| `GET api/devices/named` | router device names (DHCP static leases) |
| `PUT` / `DELETE api/devices/<mac>` | `{name, ip, move}`; 409 when the name belongs to another MAC |
| `GET api/history` | recent changes |
| `GET filter.txt` | the blocklist (with `FILTER_URL` set) |

```bash
curl -X POST localhost:9090/api/profiles/kid-1/block -H 'Content-Type: application/json' -d '{"blocked":true}'
```

## Updating

| Change | Action |
|---|---|
| new `app.py` or edited `.env` | copy it in, keep owner `1001:100`, then restart the container |
| `docker-compose.yml` | `docker compose up -d` (in OMV: Down, then Up) |
| profiles | web page (or edit `data/profiles.json`, then restart) |

After copying files as root, fix the owner again: `chown 1001:100 app.py .env`.

## Tests

```bash
python3 -m unittest
```

The tests use only the Python standard library and never touch a real router.
They cover profile validation, schedules (windows past midnight, manual
overrides, edges missed while stopped), rule ownership in AdGuard, the filter
list, recovery after a lost `state.json`, dropping connections and router device
names. One test runs the web API end to end against a fake AdGuard Home.

## Troubleshooting

- **The container exits right away, or the page shows save errors:** check the logs
  for `PermissionError` and the path it names (`docker logs adguard-toggle`).
  Usually `data/` is not writable by 1001 or `.env` is not readable.
- **The schedule runs at the wrong times:** set `TZ` in `docker-compose.yml` and
  make sure `/usr/share/zoneinfo` is mounted.
- **A device name shows red, or a MAC "not found":** set `OPENWRT_URL`/`OPENWRT_PASS`,
  and check that the device is online. The app looks MACs up through the router.
- **AdGuard update failed with the filter list:** AdGuard must be able to open
  `FILTER_URL`. Try it from the router: `wget -qO- <FILTER_URL>`.
- **History says "could not drop connections":** check that `conntrack` is
  installed on the router (`which conntrack`) and that the OpenWrt login is
  `root`. "AdGuard did not block … within 30s" means the profile's devices or
  sites didn't produce a working rule: check the profile's *AdGuard rules*.
- **A blocked app keeps working for a while:** see
  [When a block takes effect](#when-a-block-takes-effect).
- Blocks stay in place while the app is stopped. To lift them, turn the profile
  off in the page, or remove its rules in AdGuard.

## Security

The web page has **no login**. Anyone who can open it can unblock profiles and
rename devices on the router. Keep port 9090 on the LAN, and don't expose it (or
a reverse proxy in front of it) to the internet without adding authentication.
`/filter.txt` lists the blocked devices' IP addresses.

## License

[MIT](LICENSE)
