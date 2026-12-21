# bunkerweb-whitelister

A small, password-protected web page that maintains the **global IP whitelist of
[BunkerWeb](https://www.bunkerweb.io/)**. It detects the visitor's public address,
proposes it for the list, lets entries expire after a number of days or on a date
(or never), and lets you extend them. BunkerWeb picks changes up within seconds.

Built in the [Feierabend design system](https://github.com/Jake-double-one/design-systems)
(six skins, self-hosted fonts, works without JavaScript). English by default, German
included, more languages are one JSON file away.

## How it works

```
browser ──HTTPS──▶ BunkerWeb ──▶ whitelister:8080   (login, the page, the forms)
                                  │
bw-scheduler ◀── GET /ips.txt ────┘   WHITELIST_IP_URLS=http://whitelister-web:8080/ips.txt
      ▲
      └── bw-api ◀── DELETE /cache/global/whitelist/whitelist-download/<sha1(url)>.list
```

1. Entries live in a SQLite file under `/data`. Each one has a network (host or CIDR),
   a label and an end (or none).
2. `GET /ips.txt` serves the active entries, one per line. BunkerWeb's
   `whitelist-download` job fetches it like any other `WHITELIST_IP_URLS` source.
3. That job caches every URL for one hour. After each change the whitelister deletes
   the cached copy through the BunkerWeb API, which marks the whitelist plugin as
   changed; the scheduler re-downloads the list, regenerates the configuration and
   reloads BunkerWeb. If no cached copy exists yet, the job is scheduled directly
   (`POST /jobs/run`).
4. A background loop watches for entries that reach their end, triggers the same
   refresh, and deletes expired entries after `EXPIRED_RETENTION_DAYS` (they stay
   visible, marked red and extendable, until then). A storage error in one tick is logged
   and retried on the next; `GET /healthz` answers 503 if the loop ever stops. Without the
   API the hourly job still picks the list up on its own, so an expiry can lag up to an hour.
   `WHITELIST_URL` must be byte-identical to `WHITELIST_IP_URLS`: it names the cache file
   that gets dropped, and a persistent miss is shown as an API error in the header.

The whitelister never writes BunkerWeb settings. It needs an API user with
`cache_read`, `cache_delete` and `job_run` permissions only (no admin).

## Security model

The page sits in front of a sensitive control, so it is built accordingly:

- **One password, no user name.** Plain (`WHITELISTER_PASSWORD`, 12+ characters) or
  PBKDF2-SHA256 hash (`WHITELISTER_PASSWORD_HASH`, made with
  `python -m whitelister.hashpw`). Both accept Docker secrets via `*_FILE`.
  Comparison is constant-time; with a hash the full PBKDF2 work runs for wrong
  passwords too.
- **Login throttling.** Per client (IPv4 address, IPv6 /64): after `LOGIN_MAX_FAILURES` the
  client waits `LOGIN_LOCK_SECONDS`, doubling with every further failure (max 1 h). A browser
  that has logged in before carries a signed marker and is counted apart from everybody else
  on its address, so people who share your address cannot lock you out; its own failures
  still lock it. There is no lock that all clients share by default: anybody could close the
  login for everyone with a few wrong passwords a minute. `LOGIN_GLOBAL_BUDGET` brings it
  back (wrong passwords per minute from all clients together before the login closes for a
  minute; browsers with the marker pass it). Password hashing runs off the
  event loop, at most two checks at a time. Cross-site posts are refused without counting.
  Every attempt is written to the audit log.
- **Sessions.** Signed, time-limited cookie (`itsdangerous`), `HttpOnly`,
  `SameSite=Strict`, `Secure` and the `__Host-` prefix when `COOKIE_SECURE=yes`
  (default). Nothing but a random id is stored in it; the id is also kept server-side, so
  logging out really ends the session. Changing the password ends every open session at the
  next start; rotating `SESSION_SECRET` logs everyone out as well.
- **CSRF.** Every form carries a per-session token; posts are also checked against
  `Sec-Fetch-Site` and `Origin`.
- **Trusted proxies.** `TRUSTED_PROXIES` is mandatory (networks, or `none`). Forwarding
  headers are honoured only when the TCP peer is inside it; `X-Forwarded-For` is walked from
  the right, skipping trusted hops, and a chain that does not parse means no login. With
  `none` the TCP peer is the client, full stop. Uvicorn's own proxy-header handling is
  disabled so there is exactly one place that decides. Name the ingress address alone (the
  compose example pins BunkerWeb to `10.20.30.2`), never a shared subnet: every host inside
  `TRUSTED_PROXIES` can choose the client identity it reports.
- **The plain list is not public.** `/ips.txt` answers only direct requests (a forwarding
  header, `Via` or the configured `CLIENT_IP_HEADER` means "came through a proxy" and is
  refused) from
  `LIST_ALLOWED_NETWORKS`, and requires `LIST_TOKEN` in the URL when one is set (the example
  configuration sets one; the footer never shows it).
- **Headers.** Strict CSP (`default-src 'none'`, scripts, styles and fonts from `self`
  only), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`,
  `Cache-Control: no-store`, optional HSTS. No external requests from the browser.
- **Input.** Addresses are parsed with `ipaddress`; loopback, multicast, unspecified and
  reserved ranges are refused, networks wider than `MIN_PREFIX_V4` / `MIN_PREFIX_V6`
  too, as are IPv6 scope ids and inner whitespace (the stdlib accepts newlines inside a scope id,
  which would otherwise smuggle extra lines into the list; the list writer also refuses anything
  that is not one network token). Extending an entry re-applies the current policy, so a row
  accepted under an earlier, looser `MIN_PREFIX_*`/`ALLOW_PRIVATE` cannot be revived or made
  permanent once the policy is tightened; such rows are warned about at startup. Labels are
  limited to 64 characters with control characters stripped. Request bodies over 16 KB and
  chunked uploads are rejected. Templates auto-escape.
- **Container.** Multi-stage build on `python:3.15-slim` with the latest Debian
  patches, no pip at runtime, non-root user `10001`, works with `read_only: true`,
  `cap_drop: ALL` and `no-new-privileges`. Dependencies are pinned with hashes
  (`requirements.txt`), CI runs `pip-audit` and a Trivy image scan on every push and
  weekly; Dependabot keeps base image, packages and actions current.
- **Audit log.** Logins, lockouts and every add / extend / remove go to stdout as
  JSON lines with the client address.

Put the whitelister itself **behind BunkerWeb** with `USE_WHITELIST=no` on its own
service, so the whitelist can never bypass the checks in front of the page that edits it,
and add a request limit on `/login` (see the compose example).

## Quick start

```bash
cp .env.example .env         # set WHITELISTER_PASSWORD, BW_API_*, TRUSTED_PROXIES
docker compose -f docker-compose.example.yml up -d whitelister
```

BunkerWeb side (global settings):

```
USE_WHITELIST=yes
WHITELIST_IP_URLS=http://whitelister-web:8080/ips.txt?token=<LIST_TOKEN>
```

The URL must be byte-identical to `WHITELIST_URL` in the whitelister's `.env` (including the
`?token=` part when `LIST_TOKEN` is set), because the whitelister names BunkerWeb's cache file
from it.

`whitelister-web` is an alias the compose example gives the container on the `bw-services` network
only. BunkerWeb and the scheduler share two networks with the whitelister; through the alias their
requests always arrive from the network that `TRUSTED_PROXIES` and `LIST_ALLOWED_NETWORKS` name.

API side: an API user of its own for the whitelister (`API_ACL_BOOTSTRAP_FILE`, as in the compose
example) rather than the admin credentials, and `API_WHITELIST_IPS` covering the whitelister's network. The whitelister
exchanges `BW_API_USERNAME` / `BW_API_PASSWORD` for a Biscuit token at `POST /auth` and
renews it when the API answers 401, so a non-admin ACL user is enough:

```json
{
  "users": {
    "whitelister": {
      "admin": false,
      "password": "<BW_API_PASSWORD>",
      "permissions": {
        "cache": { "*": { "cache_read": true, "cache_delete": true } },
        "jobs": { "*": { "job_run": true } }
      }
    }
  }
}
```

`docker-compose.example.yml` shows the whole arrangement including the hardening
options and the BunkerWeb labels that publish the page.

### Which image tag

| Tag | What you get |
|---|---|
| `0.5.3` (exact version) | That release as it was built. Never changes, so it also never gets newer operating-system patches. |
| `0.5` (release line) | The newest `0.5.x` release, built again every Monday on the current base image. Pulling it now and then keeps the system packages patched without waiting for a release. |
| `latest` | Like the release line tag, but follows the newest release across lines. |
| `main` | The development state after every change. Not meant for production. |

The weekly rebuild takes the released code unchanged, runs the smoke test and the image scan,
and publishes only when no fixable HIGH or CRITICAL finding is left; otherwise the run fails
and the tags stay as they were. What is published is the very image that was tested and scanned:
it is built once and handed to the publishing job, which builds nothing itself.

The base image is followed by tag (`python:3.15-slim`), not pinned by digest. That is a decision:
it lets the weekly rebuild pick up operating-system patches without anybody merging a pull request.
The price is trust in the official image behind that tag.

### Make a password hash

```bash
docker run --rm -it ghcr.io/jake-double-one/bunkerweb-whitelister:0.5.3 python -m whitelister.hashpw
```

## Configuration

All variables may be given as `NAME_FILE` (path to a secret) instead.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WHITELISTER_PASSWORD` | | Login password, 12+ characters. Or: |
| `WHITELISTER_PASSWORD_HASH` | | PBKDF2 hash from `python -m whitelister.hashpw` |
| `SESSION_SECRET` | generated | 32+ characters; stored under `/data/session.key` when unset |
| `SESSION_HOURS` | `12` | Session lifetime |
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCK_SECONDS` | `3` / `30` | Throttling per client |
| `LOGIN_GLOBAL_BUDGET` | `0` | Wrong passwords per minute from all clients together before the login closes for a minute; `0` = no shared lock |
| `TRUSTED_PROXIES` | required | Networks whose forwarding headers are trusted, or `none` |
| `CLIENT_IP_HEADER` | `X-Forwarded-For` | Header carrying the client address |
| `COOKIE_SECURE` | `yes` | `Secure` cookies with `__Host-` prefix (needs HTTPS) |
| `HSTS` | `no` | Send `Strict-Transport-Security` |
| `LIST_ALLOWED_NETWORKS` | RFC 1918, loopback, ULA | Who may fetch `/ips.txt` directly |
| `LIST_TOKEN` | | Secret required as `?token=` on `/ips.txt` (recommended; empty = none) |
| `DURATION_PRESETS` | `1 7 14 30` | Day chips shown in the forms |
| `MAX_DAYS` | `3650` | Longest allowed duration |
| `EXPIRED_RETENTION_DAYS` | `7` | How long expired entries stay listed before deletion |
| `MIN_PREFIX_V4` / `MIN_PREFIX_V6` | `16` / `48` | Widest allowed network |
| `ALLOW_PRIVATE` | `yes` | Allow RFC 1918 / ULA entries |
| `PUBLIC_URL` | from the request | Origin used in invitation links, e.g. `https://whitelist.example.org` |
| `SELF_ADDRESS` | `off` | `auto` keeps the public IPv4 address of the connection the container runs on listed, see [Your own connection](#your-own-connection) |
| `SELF_ADDRESS_URLS` | three services | Two to five `https://` services that answer with the caller's address as plain text |
| `SELF_ADDRESS_INTERVAL` | `300` | Seconds between checks (60 to 3600) |
| `SELF_ADDRESS_LABEL` | `Home connection` | Label of the automatic entry |
| `INVITE_PREFIX_V6` | `64` | How much of an IPv6 address a link lists (64 to 128); raise it where a /64 is shared by several parties |
| `INVITE_QR` | `yes` | Show the invitation link as a QR code beside the invitation, to open it on a second device |
| `INVITE_WAIT_SECONDS` | `30` | Countdown shown after a link is redeemed, while BunkerWeb picks the list up; `0` = none |
| `BW_API_URL` | | e.g. `http://bw-api:8888`; unset = no API, list only |
| `BW_API_USERNAME` / `BW_API_PASSWORD` | | API user; exchanged at `POST /auth` for a Biscuit token that is renewed on 401. Works for non-admin ACL users. Or: |
| `BW_API_TOKEN` | | Bearer token (`API_TOKEN`, break-glass only) |
| `BW_API_VERIFY_TLS` | `yes` | Verify the API's certificate |
| `WHITELIST_URL` | | Exactly the URL in `WHITELIST_IP_URLS` (names the cache file) |
| `SYNC_DEBOUNCE_SECONDS` | `3` | Collect quick successive changes before one refresh |
| `SYNC_TIMEOUT_SECONDS` | `10` | API request timeout |
| `WHITELISTER_LANG` | `en` | `en`, `de`, or any `locales/<code>.json` |
| `WHITELISTER_SKIN` | `auto` | `auto`, `dark`, `amoled`, `sunset`, `light`, `mint`, `mango` |
| `TZ` | `UTC` | Time zone for display and date inputs |
| `DATA_DIR` | `/data` | SQLite file and generated session key |
| `LISTEN_HOST` / `LISTEN_PORT` | `0.0.0.0` / `8080` | |
| `LOG_LEVEL` | `info` | |

## Translations

`whitelister/locales/en.json` holds every string; `de.json` overrides what differs.
Add `fr.json` with the keys you want to translate and set `WHITELISTER_LANG=fr`;
missing keys fall back to English. Plurals use `key.one` / `key.other`.

## Everyday shortcuts

- **Extend my address.** When the visitor's own address is on the list, the header offers a
  one-click "+7 days" (the first matching preset) without scrolling to the entry.
- **Pre-filled links.** `https://whitelist.example/?add=me&days=7&label=Laptop` opens the form
  with the visitor's address, the 7-day preset and the label already set; nothing is saved
  until the button is pressed, so the CSRF protection stays intact. Behind a login proxy
  such as Authentik the query string survives the round trip, and the whitelister's own login
  returns to the same link. `add` may also be a concrete network.
- **Label suggestion.** The label field proposes the last label used in this browser, or
  "Browser · System" (a page cannot read the computer name).
- **Search, filter, sort.** From three entries on, the list gets a search box, filters for
  due-soon / forever / expired and sorting by expiry, label, network or age. Pure view logic
  in the browser; without JavaScript the full list is shown.
- **Recently.** The last five actions (added, extended, removed, expired, imported) under the
  list. The complete record stays in the audit log on stdout.
- **Did BunkerWeb pick it up?** `GET /ips.txt` records when BunkerWeb last fetched the list.
  The list header shows that time, and every entry carries ✓ when it changed before that
  fetch or … when it is still waiting for the next one. The same mark appears next to the
  visitor's own address.
- **Backup and restore.** `GET /export` downloads all entries as JSON; the import form adds
  the entries of such a file (existing networks take the file's label and end date, entries
  that are already over are skipped, policy violations stop the import before anything is
  written). Import bodies may be up to 256 KB.

## Invitations

For someone whose address you do not know and who should not need to know anything about
IP addresses: create a link under **Invitations** and send it to them.

- **Name** labels every address the link adds (for example "Tax advisor").
- **Access per address** is how long each redeemed address stays on the list.
- **Link can be used for** limits the link itself; afterwards it is dead whatever is left.
- **Addresses** is the budget of distinct addresses the link may add (IPv6 counts per /64,
  so a rotating privacy address does not eat the budget). Opening the link again from a known
  address is free and only restarts that address's period (a renewal that would gain less than
  an hour changes nothing). Colleagues can share one link; each new address uses one slot.
  "Unlimited" still stops at 1000 addresses per link, and links stop adding new entries when
  the list is within 500 rows of its limit of 5000: that room stays yours.
- **Which address.** A link lists the address the guest connects from: the IPv4 address
  itself, or for IPv6 the surrounding /64 (`INVITE_PREFIX_V6`). It refuses addresses behind
  which many clients can stand: private and carrier-NAT ranges, link-local addresses, IPv6
  tunnel and translation ranges, and the proxy's own address. If guests reach BunkerWeb with
  such an address, the proxy chain hides the real one and no link can help.

A link only ever adds. An address you listed yourself keeps its label, origin and period (a
permanent entry stays permanent); the link can only lengthen it, and only while it has budget
left for that address. If you remove an address a link had added, the link remembers that: the
slot stays spent and the page tells the person that the address was removed, instead of quietly
putting it back. That holds even if another link adds the address in the meantime; only
listing the address by hand again lifts the block. An address whose period
simply ran out may be renewed through the link as long as the link is open.

The person opens the link, sees a plain page ("Press the button and this connection is
unlocked for 14 days") and presses one button. The confirmation then runs a purely visual
countdown (`INVITE_WAIT_SECONDS`, default 30) so they do not rush to the protected site before
BunkerWeb has picked the change up. The unlock itself happens on the server: the page says so and
need not stay open. On a wide screen the page also shows the link as a QR code, for the phone
that should be unlocked too (on mobile data it is an address of its own and uses a slot); the
code is drawn inside the page, disappears once the link has no slot left, and `INVITE_QR=no`
turns it off; links pasted into messengers show a title with the link's
name and a preview card. A GET never changes anything, so mail scanners
and link previews cannot redeem a link; the button is a same-origin POST. The page shows how
many addresses are left and until when the link can be used. Only a SHA-256 of the token is
stored, so the link is shown exactly once; unknown tokens are throttled like wrong passwords,
and open links can be revoked at any time. Redemptions appear in the history as
"unlocked via link".

**The redeem path must be reachable without a login.** The route is `/i/<token>`; the page
carries its stylesheet inline, so nothing under `/static/` needs to be opened for guests
(fonts then fall back to system fonts). If the
whitelister sits behind a login proxy such as Authentik, exclude `^/i/.*` from
authentication there. If BunkerWeb only admits whitelisted clients to the whitelister's own
host, let everyone reach that path on that service, for example `WHITELIST_URI=^/i/` (or
`GREYLIST_URI=^/i/` when the host is protected with a greylist). Set `PUBLIC_URL` to the
address people reach the whitelister at, so generated links carry the right origin.

## Your own connection

When the whitelister runs at home behind the same internet connection as your own devices, it
can keep that connection's address on the list by itself, so nobody at home has to unlock
their address after the provider hands out a new one. Switch it on with `SELF_ADDRESS=auto`.

- **Where the address comes from.** Every `SELF_ADDRESS_INTERVAL` seconds the container asks
  the services in `SELF_ADDRESS_URLS` over HTTPS which address its request came from (by
  default `api.ipify.org`, `icanhazip.com` and `checkip.amazonaws.com`, three different
  operators). The address is taken only when at least two services name it and they are the
  majority of those that answered. One wrong or compromised service can therefore neither put a
  foreign address on your list nor keep the right one off it; private and carrier-NAT addresses are refused. IPv6 is not covered.
  The services must sit on different hosts. Each gets ten seconds and may answer with at most
  64 bytes, uncompressed and without a redirect; proxy settings from the environment are
  ignored on purpose, because a proxy's address is not your connection's.
- **One managed entry.** The address gets an entry marked "automatic", without extend and
  remove buttons. It runs out after one day and every successful check moves that end
  forward without bothering BunkerWeb. If the checks fail for a day, the entry lapses by
  itself; the page shows a warning from the first failed check on.
- **When the address changes** the new one is listed and the old automatic entry is removed
  at once, because that address now belongs to somebody else. Until the next check plus
  BunkerWeb's pickup (about five minutes with the defaults) you are locked out from home,
  so keep the whitelister's own login reachable without the whitelist.
- **Your entries stay yours.** The automation only touches the entry it made. If you listed
  the same address by hand, your entry stays as it is and is never removed by an address
  change; adding the address by hand is also how you take the automatic entry over. Switching
  `SELF_ADDRESS` off removes the automatic entry at the next start. Invitation links, import and export leave the automatic entry alone; a guest who
  opens a link from inside the house is told that the connection is unlocked already and
  spends no slot.
- **What it implies.** Every device behind your router is unlocked, guest Wi-Fi included.
  With a shared IPv4 address (DS-Lite, carrier NAT that hands out public-looking addresses)
  you would unlock other customers too; the app cannot detect that. The feature helps only
  when requests from home reach BunkerWeb with the public address; if your DNS answers with
  the LAN address at home, BunkerWeb sees private addresses and those need their own entry.
- The container needs outbound internet access and DNS for this. It is the only connection
  the whitelister opens to the internet, and it is off by default.

## Install as an app

The page is a progressive web app: browsers offer "Install" / "Add to Home Screen" and
open it in its own window with the brand icon. Installation needs HTTPS (BunkerWeb in
front provides it) and works on plain `http://localhost` for testing.

The service worker keeps only the static shell (`/static/`: styles, script, fonts, icons)
and the public `/offline` page in a cache named after the release, so an update replaces
it completely. Pages, forms, the session and `/ips.txt` are never cached: every navigation
goes to the network, and without a connection the offline page is shown instead. Nothing
from the whitelist is stored on the device.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.txt && pip install pytest ruff
ruff check . && ruff format --check . && pytest
WHITELISTER_PASSWORD=local-dev-password COOKIE_SECURE=no TRUSTED_PROXIES=none DATA_DIR=./data python -m whitelister
```

Re-pin dependencies to the newest releases with `scripts/compile-requirements.sh`.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `GET /login`, `POST /login` | everyone | Password form |
| `GET /` | session | The page |
| `POST /entries`, `/entries/{id}/extend`, `/entries/{id}/delete` | session + CSRF | Changes |
| `POST /logout` | session + CSRF | |
| `GET /ips.txt` | direct requests from `LIST_ALLOWED_NETWORKS` | The list for BunkerWeb |
| `GET /healthz` | everyone | `{"status":"ok"}`, 503 when the background loop has stopped |
| `POST /invites`, `POST /invites/{id}/revoke` | session + CSRF | Create and revoke invitation links |
| `GET /i/{token}`, `POST /i/{token}` | whoever has the link | Invitation page; the POST adds the visitor's address |
| `GET /whoami` | session | The address this request arrives from, as JSON; used by the "check my address again" button |
| `GET /export` | session | JSON backup of all entries |
| `POST /import` | session + CSRF | Restore entries from such a backup (≤ 256 KB) |
| `GET /sw.js`, `GET /offline`, `GET /static/manifest.webmanifest` | everyone | Installable-app shell, holds no data |

## Security audit

A full audit with the Cloudflare `security-audit` skill (profile standard: reconnaissance,
three hunter waves, coverage critics, independent validation and record verification, all
target execution in an OS sandbox) was run on v0.1.0 before the fixes in this version. The
reports are under `docs/security-audit/run-1/`: two confirmed low findings (both fixed here,
with regression tests) and three leads that need owner-observed BunkerWeb or deployment facts.

A second full run (same profile, five hunter waves, seven coverage critics) was made on v0.4.2,
focused on everything added since run-1 (invitation links, Open Graph preview, countdown,
export/import, prefill links, PWA, Biscuit token auth). Reports under `docs/security-audit/run-2/`:
five confirmed low findings (all on the seams of the invitation feature and the prefill link,
fixed in 0.4.3 with regression tests), two leads that need owner-observed deployment facts, and
all five run-1 leads re-examined and resolved in the current source.

A third full run (same profile; 16 hunters, two coverage critics, 20 verifiers) was made on
v0.4.6, focused on everything changed since run-2 (invitation state logic, `/whoami`, the QR
code and its new dependency, Python 3.15, the re-pinned requirements, daily Dependabot). Reports
under `docs/security-audit/run-3/`: four of the five run-2 findings stayed closed, six records
were confirmed (five low, one informational; all fixed in 0.4.7 with regression tests), and four
leads need facts only the running deployment or the GitHub settings can show; two of them were
closed from the source side in 0.4.7 anyway (no trailing-slash redirects, publishing in its own
job with SHA-pinned actions).

A fourth run on 0.5.2 used the skill's newer unit-review workflow (every file read by a reviewer,
a second check of each finding, cross-unit, history, dependency and chain passes; no code
executed). Nothing critical or high; two medium and fourteen low findings, most of them
conditional, fixed in 0.5.3. `docs/security-audit/run-4/` holds the report and a table of what
became of each finding; `THREAT-MODEL.md` is the threat model the reviewers worked from.

## License

MIT
