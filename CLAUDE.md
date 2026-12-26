# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A single-file Python parental-control service ([app.py](app.py)) on top of AdGuard Home. Each **profile** (e.g. Kid 1, Kid 2, TV) has devices (IP, CIDR or MAC), blocked sites, a manual block switch and optional weekly time windows. Blocking adds `$client` rules to AdGuard Home, either in one filter list served by the app (`FILTER_URL`) or in the custom filtering rules; allowing removes them. A web page manages profiles and router device names. It uses only the Python standard library (no requirements file) and runs on the stock `python:3.12-alpine` image, so [docker-compose.yml](docker-compose.yml) is the whole deployment (no build; the [Dockerfile](Dockerfile) is an unused alternative). On OMV the compose file is pasted into the compose plugin with `.` replaced by the absolute app folder path.

## Commands

```bash
# Run with Docker. The project dir is mounted read-only at /app, data/ is mounted
# writable. app.py loads .env itself on startup (overriding compose env), so edits
# to app.py or .env only need:
docker compose restart
# Recreate only after changing docker-compose.yml
docker compose up -d
docker compose logs -f adguard-toggle

# Run locally (config from env vars / .env, defaults are in app.py)
ENV_FILE=/path/to/test.env DATA_DIR=/tmp/pc-data python3 app.py

# Check it's running
curl localhost:9090/api/status
curl -X POST localhost:9090/api/profiles/kid-1/block -H 'Content-Type: application/json' -d '{"blocked":true}'
```

```bash
# Tests (standard library unittest, no router needed, under a second)
python3 -m unittest
```

Tests live in `tests/` and must be imported via `tests/support.py` (it sets `ENV_FILE`/`DATA_DIR` before importing `app`, so a real `.env` is never read). `reset(self)` gives each test a fresh data folder and clean module state. `FakeAdGuard` stands in for `app.agh`. `test_http.py` runs the real `Handler` against an HTTP fake AdGuard that downloads `/filter.txt` like the real one. Run the tests after changing `app.py`. There is no linter config, build step or CI.

## Architecture

- **Storage is two JSON files in `DATA_DIR`** (default `./data`). `profiles.json` is the configuration (`{"profiles": [{id, name, clients, sites, schedule: {enabled, windows: [{days: [0=Mon..6=Sun], start, end}]}}]}`), editable by hand or via the API. If it is missing, `SEED` (Kid 1, Kid 2, TV, no devices) is written. `state.json` is runtime state: switch position per profile, source (`manual`/`schedule`), last seen in-window flag, and `owned_rules`. Writes are atomic (tmp file + `os.replace`).
- **Threads.** `worker()` runs `tick()` every `POLL_SECONDS` on the main thread. `ThreadingHTTPServer` runs on a daemon thread. Both share `profiles`, `rt`, `hosts` and `history` under `lock`. API changes call `wake.set()` so the worker applies them immediately.
- **Schedule is edge-triggered.** When a profile's in-window state changes (or its schedule is first enabled/edited), the switch is set to match the window. A manual toggle overrides it until the next window edge. A window with `end <= start` runs past midnight, and `days` refers to the start day.
- **Rule ownership.** `reconcile()` reads `/filtering/status`, drops every rule in `owned_rules` (what the app wrote last time), appends the rules of all blocked profiles, and writes back only if something changed. User rules the app doesn't own are kept. Removed or edited profiles are cleaned up, and manual deletions in AdGuard are re-added on the next tick. Rule format is `||site^$client=ip1|ip2`. A profile with no resolved devices produces no rules, never a global rule.
- **Filter list mode** (`FILTER_URL` set): the rules go into one AdGuard filter list named `LIST_NAME` instead of the custom rules, and the app's old custom rules are removed. The app serves the list at `GET /filter.txt`, built live from the current state with a commented section per blocked profile (`list_body()`). It returns 503 while recovering, so AdGuard keeps its copy. `sync_list()` points the list at `FILTER_URL?v=<hash>&b=<blocked ids>`. A content change changes the URL, and AdGuard's `set_url` then re-downloads only this list (`/filtering/refresh` would re-download every list). `b` lets `adopt()` recover the switch positions. Duplicates are removed and a disabled list is re-enabled. With `FILTER_URL` empty the list is removed and the rules go back to the custom rules. AdGuard keeps its last downloaded copy when the app is down, so blocks still persist.
- **Dropping connections** (profile flag `drop_connections`, needs `OPENWRT_URL`). DNS blocking alone doesn't stop apps with open connections. After a successful sync, `reconcile()` compares the blocked ids with `applied` (the ids AdGuard had after the previous sync; `None` until the first sync, so a restart never drops). For each newly blocked profile with the flag set, it starts a `drop_connections()` thread. That thread polls `/filtering/check_host?name=<first site>&client=<ip>` until it reports `FilteredBlackList`, because AdGuard reloads its filters asynchronously after `set_url`/`set_rules`. It gives up after 30s. Then it runs `conntrack -D -s <ip>` (`-f ipv6` for v6) on the router through `router_exec()` (ubus `file.exec`) for each single-address id; CIDRs are skipped. conntrack exits 1 when it deletes 0 flows, so success is parsed from "N flow entries". The README documents the matching AdGuard TTL settings (`cache_ttl_max`).
- **Rules persist on shutdown.** Stopping the app does not lift blocks.
- **Restart consistency** (`load_data()`, `tick()`, `reconcile()`):
  - An invalid `profiles.json` (or duplicate ids) stops the app with a clear message. It is never overwritten.
  - An unreadable `state.json` is moved to `state.json.bad`. When state is missing, `adopt()` takes the switch positions from AdGuard: a profile whose rules are present is blocked (source `recovered`).
  - Every rule any profile could produce counts as owned, on top of `owned_rules`, so lost state never orphans rules. Side effect: a hand-written AdGuard rule in exactly the app's format is treated as the app's.
  - `checked_at` (saved every tick) catches schedule edges missed while stopped, even when a window opened and closed entirely during the downtime.
  - `mac_ips` keeps the last known MAC→IP map, so MAC-based blocks survive the router being unreachable at startup.
  - State of profiles removed from `profiles.json` by hand is pruned.
  - The first successful sync logs a "Startup check" history entry.
- **MAC addresses.** AdGuard only matches persistent clients by MAC when it is the DHCP server, which it isn't here (OpenWrt dnsmasq is). So MACs are resolved to current IPv4 and IPv6 addresses through OpenWrt ubus (`session.login`, then `luci-rpc.getHostHints`) when `OPENWRT_URL` is set. Unresolved MACs are shown in the UI.
- **The web UI is three inline pages built by `page()` from the shared `SHELL` (CSS, nav, JS helpers):** `/` = `PROFILES_PAGE` (polls `api/status` every 5s; tiles show device names only, unnamed entries as a count, and the rules only in the edit dialog), `/devices` = `DEVICES_PAGE`, `/history` = `HISTORY_PAGE` (polls `api/history`). Links and fetch paths are relative (`api/...`, `devices`, `./`) so the pages also work behind a reverse proxy on a subpath; keep them relative. `status_json()`, `history_json()` and `devices_json()` are the contract between the backend and the pages. API: `GET api/status|history|devices|devices/named`, `POST api/devices/refresh`, `PUT/DELETE api/devices/<mac>` (`{"name", "ip", "move"}`; 409 when the name belongs to another MAC and `move` isn't set), `POST api/profiles`, `PUT/DELETE api/profiles/<id>`, `POST api/profiles/<id>/block {"blocked": bool}`.
- **The Devices list is on-demand only.** `fetch_devices()` runs only on `POST api/devices/refresh`, never from the worker. It merges OpenWrt host hints (MAC + hostname, if `OPENWRT_URL` is set) with AdGuard `/clients` (persistent and runtime clients from rDNS/ARP/hosts), drops loopback, multicast and link-local addresses, and keeps the last good list if both sources fail. It's held in memory only. The Profile column is computed at read time by `used_by()` (exact MAC or IP/CIDR containment). Column sorting and the filter box run in the browser; IP order is the server's order (`fetch_devices()` sorts by address).
- **Device names** are OpenWrt `dhcp host` sections, edited from the Devices page through ubus `uci` (same LuCI login). `set_host()` mirrors the user's shell script: delete hosts with the same MAC or name (case-insensitive; `mac` may be a list or space-separated), add `name` + uppercase `mac` (+ `ip`, `dns='1'` with a fixed IP), commit `dhcp` (procd reloads dnsmasq). `write_hosts()` reverts staged changes first and on failure, and reads back after commit, because ubus stages changes per session and an expired session silently drops them. `router_lock` serialises writes. `static_hosts()` is read during `fetch_devices()`; `devices_json()` adds `static` per device and `static_hosts`. Names apply on the device's next DHCP lease. `named_json()` (`GET api/devices/named`) reads the dhcp hosts live (falling back to the cached list). The Profiles page uses it to show device names on the cards and to offer named devices as checkboxes in the profile dialog. They are saved as their MACs, and any other IP, CIDR or MAC stays in the text box.
- **GL.iNet auth** (only when `GLINET_URL` is set). `agh()` logs in through the router's `/rpc` (`challenge`, then MD5-crypt with `md5crypt()`, then `login`). It sends the `sid` as the `Admin-Token` cookie and logs in again once on a 401 or 403.
- The web page has no authentication; it is meant for LAN use only (see the TODO in `app.py`).

## Configuration

Env vars, mostly in `.env` (see [docker-compose.yml](docker-compose.yml) for the rest). The documented target is a plain AdGuard Home on an OpenWrt router (Basic auth), with the app on an OMV box. Machine-specific deployment notes (hosts, paths, URLs) are in `CLAUDE.local.md`, which is git-ignored; never put them in tracked files. [.env.example](.env.example) lists the variables. Variables: `AGH_URL` (must include `/control`), `GLINET_URL` (empty for plain AdGuard), `AGH_USER`/`AGH_PASS`, `OPENWRT_URL`/`OPENWRT_USER`/`OPENWRT_PASS` (LuCI login for MAC lookup and device names; empty URL disables both), `FILTER_URL` (where AdGuard downloads the list, an address of the app ending in `/filter.txt`; empty = custom rules), `SITES` (only seeds new profiles), `DATA_DIR`, `POLL_SECONDS` (default 30), `WEB_PORT`, `TZ` (schedule times are local time).

## Repository hygiene

`.env`, `data/` (real device IPs and MACs), `CLAUDE.local.md` and backups are git-ignored. Keep real names, IPs, MACs, hostnames and domains out of tracked files: use `192.168.1.x` examples and generic profile names.
