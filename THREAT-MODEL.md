# Threat model: bunkerweb-whitelister
<!-- threat-model-format: 1 -->

Draft written by an agent from the code and the README at 0.5.2. Statements marked `(assumed)`
are not stated in the repository; the owner should confirm or correct them.

## System
A small FastAPI service that maintains the global IP whitelist of a BunkerWeb reverse proxy:
entries (address or network, label, optional end) in SQLite, a plain list at `/ips.txt` that the
BunkerWeb scheduler downloads, and a call to the BunkerWeb API after every change. It ships as one
container image (`python -m whitelister`, one process, uid 10001) and runs behind BunkerWeb, which
terminates TLS and is the only peer in `TRUSTED_PROXIES`. The login page and `/i/<token>` are
reachable from the internet without the whitelist (assumed). One operator, one shared password, no
tenants. `tests/`, `docs/` and `scripts/` do not ship in the image.

## Principals
- P1 Anonymous internet client: anyone who can send requests through BunkerWeb. Controls: every
  header, path, query and body of its requests, and the address it connects from. Trusted for: nothing.
- P2 Invitation-link holder: anyone who has a `/i/<token>` link. Controls: its requests and the
  address it connects from. Trusted for: putting that one address on the list for the link's period,
  within the link's budget.
- P3 Host on the list network: a peer in `LIST_ALLOWED_NETWORKS` (the BunkerWeb scheduler and, by
  default, every private address) that reaches the container directly. Controls: its requests to
  `/ips.txt`. Trusted for: reading the list (with `LIST_TOKEN` when set).
- P4 External services: the BunkerWeb API and, with `SELF_ADDRESS=auto`, the address services in
  `SELF_ADDRESS_URLS`. Control: their responses. Trusted for: the BunkerWeb API for accepting refresh
  calls; one address service alone for nothing.
- P5 Operator: knows the password. Controls: entries, invitation links, import files. Trusted for:
  every change to the list. May still be the victim of a cross-site request or a crafted link.
- P6 Container operator: sets the environment, secrets and the data volume. Trusted for: everything.
- P7 Contributors and automation: Dependabot, GitHub Actions, upstream packages and base images.
  Control: pull requests, action code, package contents. Trusted for: nothing before review and CI.

## Assets
- A1 The whitelist: an entry lets its network bypass BunkerWeb's protection of every proxied service.
- A2 The operator session and password: full control of A1.
- A3 Invitation tokens: each can add addresses to A1 until spent, expired or revoked.
- A4 BunkerWeb API credentials and `LIST_TOKEN`.
- A5 Availability of the operator page, of `/ips.txt` and of the refresh path: losing them freezes A1.
- A6 The published image and its build inputs.
- A7 The audit trail and on-page history.

## Wanted
- W1 Any way for P1 or P2 to put an address or network on the list that they are not entitled to:
  another address than the one they connect from, a wider network, a longer period, past a link's
  budget, after revocation or removal. Where: S3, S5. Why: it defeats the product's one purpose. (assumed)
- W2 Authentication or session bypass, session fixation, a session that outlives its end, CSRF on a
  state-changing route. Where: S1, S2. Why: A2. (assumed)
- W3 Spoofing the client address (forwarding headers, Host) so that throttles, `add=me`, link
  redemption or the audit trail see another address. Where: S5, S3. Why: W1 depends on it. (assumed)
- W4 Reading the list, tokens or secrets without the right to: `/ips.txt` from outside, a token in a
  log, a response, a cache or a redirect. Where: S4, S3, S8. (assumed)
- W5 A lower-trust party keeping the operator out or the list stale: lockout through shared limits,
  event-loop blocking, unbounded memory or rows, a refresh that silently never arrives. Where: S1, S3, S7. (assumed)
- W6 Injection into the list file, HTML, SQL, log lines, CSS or SVG from P1, P2 or an import file.
  Where: S2, S6, S4. (assumed)
- W7 One address service, or a response it controls, getting an address listed or removed. Where: S7. (assumed)
- W8 A build input or automation step that can change the published image without review. Where: S9. (assumed)

## Not wanted
- N1 Anyone who sees an invitation link (address bar, QR code on a shared screen, messenger) can use
  it. Reason: a link is a bearer capability by design; `INVITE_QR=no` exists. Source: README "Invitations".
- N2 With `SELF_ADDRESS=auto` every device behind the home router is unlocked, also on a shared
  carrier address. Reason: documented consequence of the feature. Source: README "Your own connection".
- N3 Removing an entry marks the address as removed for every link that had added it.
  Reason: documented behaviour. Source: README "Invitations".
- N4 Without `LIST_TOKEN`, every host in `LIST_ALLOWED_NETWORKS` can read the list. Reason:
  operator's configuration, warned about at start. Source: README "Security model", start-up log.
- N6 The base image is followed by its tag, not pinned by digest. Reason: accepted risk, so that
  the weekly rebuild brings operating-system patches without a manual step. Source: owner decision
  of 2026-12-21, README "Which image tag".
- N5 Anything only P6 can cause through environment variables, secret files or the data volume.
  Reason: trusted principal. Source: README "Configuration".

## Validation
- V1 A finding names the request (method, path, headers, body), the principal that sends it and the
  handler path to the operation, with file and line for each step.
- V2 A denial of service counts when P1 or P2 causes it with a bounded number of requests and the
  effect reaches another principal; say how many requests and what stays affected for how long.
- V3 A finding that depends on BunkerWeb's behaviour (headers it sets, HSTS, logging, job timing)
  states that fact as its condition; the repository cannot show it.
- V4 The test suite is `pytest -q` (in-process, fake BunkerWeb API in `tests/conftest.py`); a finding
  is stronger with the helper calls that would reproduce it.

## Surfaces
### S1 Login and session
- paths: `whitelister/app.py`, `whitelister/security.py`, `whitelister/templates/login.html`
- reached by: P1, P5
- input: password, `next`, cookies, `Origin`, `Sec-Fetch-Site`, `Host`
- invariants:
  - I1 A password check always runs the full comparison or PBKDF2 and at most two run at once. Enforced: `whitelister/security.py` `PasswordChecker`, `whitelister/app.py` `hash_slots`.
  - I2 A client is locked after `LOGIN_MAX_FAILURES`; a browser carrying a valid known-browser marker is counted apart from its address, and that marker is bound to the current password. There is no lock shared by all clients unless `LOGIN_GLOBAL_BUDGET` sets one. Enforced: `whitelister/security.py` `LoginThrottle`, `whitelister/app.py` `known_browser`.
  - I3 A session is valid only with a correct signature, within its age and with its id stored server-side; a password change, or a start without a recorded password fingerprint, ends all sessions. Enforced: `whitelister/app.py` `current_session`, `whitelister/security.py` `SessionCodec`.
  - I4 `next` is only ever a local path. Enforced: `whitelister/app.py` `safe_next`.
- sinks: session creation, redirect target

### S2 Operator actions
- paths: `whitelister/app.py`, `whitelister/entries.py`, `whitelister/templates/index.html`
- reached by: P5 (P1 through the operator's browser)
- input: form fields, import file (JSON, 256 KiB), query of the prefill link
- invariants:
  - I5 Every state-changing route requires a session, a same-origin request and the per-session CSRF token; `/import` checks the session before it parses the body. Enforced: `whitelister/app.py` `require_post`, `same_origin`.
  - I6 Every network that is stored passed the entry policy (prefix limits, no reserved ranges, no scope id, no whitespace). Enforced: `whitelister/entries.py` `parse_network`.
  - I7 The automatic entry (`created_by == "self"`) cannot be extended, removed, imported over or exported. Enforced: `whitelister/app.py` `extend_entry`, `delete_entry`, `import_entries`, `export_entries`.
  - I8 An import is stored completely or not at all. Enforced: `whitelister/entries.py` `EntryStore.atomic`.
- sinks: SQLite writes, the list, flash cookie, BunkerWeb refresh

### S3 Invitation links
- paths: `whitelister/app.py`, `whitelister/entries.py`, `whitelister/templates/invite.html`
- reached by: P1, P2
- input: token in the path, `Host`, `Origin`, the connecting address
- invariants:
  - I9 Only the SHA-256 of a token is stored and looked up; unknown, expired and revoked links give the same 404 and count as a failure for the caller's address (while that address is locked they are refused without counting); a valid link is never refused because of that address's failures. Enforced: `whitelister/app.py` `open_invite`.
  - I10 A GET never changes state; the POST requires a same-origin request. Enforced: `whitelister/app.py` `invite_page`, `invite_redeem`.
  - I11 A redemption lists only the caller's resolved address (IPv4 host, IPv6 prefix of `INVITE_PREFIX_V6`), never an internal, shared, tunnel or proxy address, for at most the current `MAX_DAYS`, and that address passes the entry policy. Enforced: `whitelister/app.py` `redeemer_network`.
  - I12 Budget check, reserve check and write are one atomic step; a link stops at its budget, at 1000 addresses when unlimited, and 500 rows before the list is full. Enforced: `whitelister/app.py` `redeem_step`, `whitelister/entries.py` `EntryStore.atomic`, `has_room_for_invite`.
  - I13 A link only adds: it never shortens or relabels an entry it did not make, and an address the operator removed stays refused for that link until the operator lists it again. Enforced: `whitelister/app.py` `invite_status`, `redeem_step`.
  - I14 The QR code is drawn only for a valid open link with a slot left and for text of at most 512 characters. Enforced: `whitelister/app.py` `invite_view`, `qr_code`.
- sinks: SQLite writes, the list, BunkerWeb refresh, HTML and SVG output

### S4 The list for BunkerWeb
- paths: `whitelister/app.py`, `whitelister/entries.py`
- reached by: P1, P3
- input: peer address, headers, `token` query
- invariants:
  - I15 `/ips.txt` answers only a direct peer in `LIST_ALLOWED_NETWORKS` without forwarding headers (including `Via` and the configured client header) and, when set, with the right token compared in constant time. Enforced: `whitelister/app.py` `ips_txt`, `whitelister/security.py` `has_forwarding_headers`.
  - I16 Every line of the list is one printable network token. Enforced: `whitelister/entries.py` `render_list`, `is_list_token`.
- sinks: the list body, the fetch mark

### S5 Client identity
- paths: `whitelister/security.py`, `whitelister/config.py`, `whitelister/app.py`
- reached by: P1, P2
- input: TCP peer, `X-Forwarded-For` or the configured header, `Host`
- invariants:
  - I17 Forwarding headers count only from a peer in `TRUSTED_PROXIES`, walked from the right; a trusted peer that names no client yields no address. Enforced: `whitelister/security.py` `resolve_client_ip`.
  - I18 A `Host` header that is not a plain name or address is refused. Enforced: `whitelister/app.py` `SecurityHeadersMiddleware`, `HOST_RE`.
- sinks: throttle keys, redeemed address, audit trail, links built from `Host`

### S6 Pages and client code
- paths: `whitelister/templates/**`, `whitelister/static/*.js`, `whitelister/static/*.css`, `whitelister/static/manifest.webmanifest`, `whitelister/i18n.py`, `whitelister/locales/*.json`
- reached by: P1, P2, P5
- input: labels, link names, addresses, flash text, `/whoami` JSON
- invariants:
  - I19 Templates autoescape; the only unescaped value is the packaged stylesheet. Enforced: `whitelister/app.py` `create_app` (Jinja environment), `whitelister/templates/invite.html`.
  - I20 Every response carries the CSP with a per-response style nonce and no inline script. Enforced: `whitelister/app.py` `SecurityHeadersMiddleware`.
  - I21 The service worker caches only `/static/` and `/offline`. Enforced: `whitelister/static/sw.js`.
- sinks: HTML, inline CSS and SVG, DOM writes, browser caches

### S7 Outbound calls
- paths: `whitelister/bunkerweb.py`, `whitelister/selfaddr.py`
- reached by: P4
- input: HTTP responses of the BunkerWeb API and of the address services
- invariants:
  - I22 An own address is taken only when at least two services on different hosts name the same public IPv4 address and they are the majority of the answers; answers are at most 64 bytes, uncompressed, without redirect, within ten seconds each. Enforced: `whitelister/selfaddr.py` `SelfAddress.lookup`, `_ask`, `parse_answer`, `whitelister/config.py` `load_settings`.
  - I23 The automation changes only entries it made. Enforced: `whitelister/selfaddr.py` `SelfAddress._apply`.
  - I24 The BunkerWeb client follows no redirects and calls fixed paths. Enforced: `whitelister/bunkerweb.py` `BunkerWebClient`.
- sinks: SQLite writes, the list, bearer token use

### S8 Configuration and secrets
- paths: `whitelister/config.py`, `whitelister/__main__.py`, `whitelister/hashpw.py`, `.env.example`, `docker-compose.example.yml`
- reached by: P6
- input: environment variables, `*_FILE` secrets, the data directory
- invariants:
  - I25 Placeholder secrets, a short password and a malformed password hash are refused at start. Enforced: `whitelister/config.py` `load_settings`.
  - I26 The generated session key is created with mode 0600. Enforced: `whitelister/config.py` `_load_or_create_secret`.
- sinks: process start, key file

### S9 Build and release
- paths: `Dockerfile`, `.dockerignore`, `.github/**`, `requirements.in`, `requirements.txt`, `requirements-dev.in`, `requirements-dev.txt`, `pyproject.toml`, `scripts/*`
- reached by: P7
- input: pull requests, action code, package and base-image contents
- invariants:
  - I27 Python packages install only with matching hashes, in the image and in the CI test job. Enforced: `Dockerfile` (`--require-hashes`), `requirements.txt`, `requirements-dev.txt`, `.github/workflows/ci.yml` `test`.
  - I28 Only the publish jobs hold a token that may write packages; they run only on `main`, on version tags and on the weekly schedule, never for pull requests, run no third-party action and push the image that the gate job built, tested and scanned. Enforced: `.github/workflows/ci.yml` `publish`, `.github/workflows/refresh.yml` `publish`.
  - I29 Actions are pinned by commit. Enforced: `.github/workflows/ci.yml`, `.github/workflows/refresh.yml`.
- sinks: the published image and its tags

## Global invariants
- G1 The application runs as one process; store steps that check and then write are atomic. Enforced: `whitelister/__main__.py` `main`, `whitelister/entries.py` `EntryStore.atomic`.
- G2 Request bodies are limited to 16 KiB (256 KiB for `/import`), chunked uploads are refused, and a request with a body that names a form charset other than UTF-8 is refused. Enforced: `whitelister/app.py` `SecurityHeadersMiddleware`.
- G3 Every SQL statement is parameterised. Enforced: `whitelister/entries.py` `EntryStore`.
