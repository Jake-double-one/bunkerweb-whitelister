"""The web application: login, the whitelist page and the plain list for BunkerWeb."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo

import segno
from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.base import BaseHTTPMiddleware

from . import __version__
from .bunkerweb import BunkerWebClient, Syncer
from .config import INVITE_REFUSED_NETWORKS, Settings
from .entries import (
    Entry,
    EntryStore,
    Invite,
    ValidationError,
    expiry_from_date,
    expiry_from_days,
    network_text,
    normalize_label,
    parse_network,
    policy_violations,
    render_list,
)
from .i18n import Translator
from .security import (
    LoginThrottle,
    PasswordChecker,
    Session,
    SessionCodec,
    has_forwarding_headers,
    in_networks,
    parse_ip,
    resolve_client_ip,
    throttle_key,
)
from .selfaddr import SELF_ORIGIN, SelfAddress

log = logging.getLogger("whitelister")
audit = logging.getLogger("whitelister.audit")

BASE_DIR = Path(__file__).parent
MAX_BODY = 16 * 1024
SKINS = ("dark", "amoled", "sunset", "light", "mint", "mango")
DUE_SOON = timedelta(days=3)
MAX_IMPORT_BODY = 256 * 1024  # a JSON backup of the list; everything else stays at MAX_BODY
HISTORY_ROWS = 5
INVITE_LINK_DAYS = (7, 14, 30)  # how long a link can be redeemed
INVITE_ADDRESS_CHOICES = (1, 3, 5, 10, 0)  # 0 = unlimited
INVITE_KEEP_DAYS = 30  # closed links stay visible in the store this long for the history, then go
QUICK_EXTEND_DAYS = 7
INVITE_RENEWAL_GAIN = timedelta(hours=1)  # a renewal must gain at least this, else it is a no-op (no refresh, no event)
CREDENTIAL_KEY = "credential"  # meta: keyed fingerprint of the configured password, to notice a change
KNOWN_BROWSER_SECONDS = 365 * 24 * 3600
QR_MAX_TEXT = 512  # an invitation link is under 200 characters; anything longer gets no code
LIST_FETCHED_KEY = "list_fetched_at"
HOST_RE = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?")
CHARSET_RE = re.compile(r"charset\s*=\s*([^;,]*)", re.IGNORECASE)
LIST_DENIED_LOG_SECONDS = 10  # refused list requests are logged at most this often (anyone can cause them)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, hsts: bool) -> None:
        super().__init__(app)
        self.hsts = hsts

    async def dispatch(self, request: Request, call_next):
        length = request.headers.get("content-length")
        limit = MAX_IMPORT_BODY if request.url.path == "/import" else MAX_BODY
        if length and length.isdigit() and int(length) > limit:
            return PlainTextResponse("request too large", status_code=413)
        if request.method in ("POST", "PUT", "PATCH") and "chunked" in request.headers.get("transfer-encoding", "").lower():
            return PlainTextResponse("length required", status_code=411)
        if request.method in ("POST", "PUT", "PATCH"):
            # The form parser decodes with whatever codec the client names, and some are very slow. Every
            # `charset=` in the header counts, also a second one or one inside a quoted value: the parser
            # and this check must never disagree about which one applies.
            named = CHARSET_RE.findall(",".join(request.headers.getlist("content-type")))
            if any(value.strip("\"' \t").lower() not in ("utf-8", "utf8") for value in named):
                return PlainTextResponse("unsupported charset", status_code=415)
        host = request.headers.get("host")
        if host is not None and not HOST_RE.fullmatch(host):
            # the Host value ends up in links (when PUBLIC_URL is unset): only a plain name or address may
            return PlainTextResponse("bad host", status_code=400)
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce  # the page's one inline <style> (entry rails) carries it
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = (
            f"default-src 'none'; script-src 'self'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
        )
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        # "same-origin", not "no-referrer": Chromium sends "Origin: null" on form posts under no-referrer,
        # which the same-origin check below would (rightly) refuse.
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if not request.url.path.startswith("/static/") and request.url.path != "/i/og.png":
            h["Cache-Control"] = "no-store"
        if self.hsts:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


def create_app(
    settings: Settings,
    store: EntryStore | None = None,
    client: BunkerWebClient | None = None,
    self_address: SelfAddress | None = None,
) -> FastAPI:
    t = Translator(settings.language)
    tz = _timezone()
    store = store or EntryStore(settings.data_dir / "whitelist.sqlite3")
    client = client or BunkerWebClient(settings)
    syncer = Syncer(client, store, settings)
    try:
        self_label = normalize_label(settings.self_address_label) or t("self.label")
    except ValidationError:
        self_label = t("self.label")
    self_address = self_address or SelfAddress(settings, store, self_label, syncer.request_refresh)
    if not self_address.enabled:
        self_address.retire()  # switched off: an automatic entry from an earlier run does not linger
    codec = SessionCodec(settings.session_secret, settings.session_hours * 3600)
    flash_codec = URLSafeTimedSerializer(settings.session_secret, salt="whitelister.flash")
    checker = PasswordChecker(settings.password, settings.password_hash)
    throttle = LoginThrottle(settings.login_max_failures, settings.login_lock_seconds, global_budget=settings.login_global_budget or None)
    # unknown tokens cost like wrong passwords per address, but there is no shared budget: a 192-bit token
    # cannot be guessed, and a shared lock would only let a handful of strangers lock every guest out
    invite_throttle = LoginThrottle(settings.login_max_failures, settings.login_lock_seconds, global_budget=None)
    list_denied = {"at": float("-inf"), "suppressed": 0}
    hash_slots = asyncio.Semaphore(2)  # password checks run in a thread, at most two at a time
    cookie_name = "__Host-wl_session" if settings.cookie_secure else "wl_session"
    flash_cookie = "__Host-wl_flash" if settings.cookie_secure else "wl_flash"
    # A browser that logged in once keeps this signed marker. It opens nothing; it only lets that browser
    # past the lock that wrong passwords from anywhere put on the login for everybody.
    # The marker is bound to the password it was earned with: a new password voids it like the sessions.
    credential = hmac.new(
        settings.session_secret, ("credential:" + (settings.password_hash or settings.password or "")).encode(), hashlib.sha256
    ).hexdigest()
    known_codec = URLSafeTimedSerializer(settings.session_secret, salt="whitelister.known:" + credential)
    known_cookie = "__Host-wl_known" if settings.cookie_secure else "wl_known"

    # A new password ends the sessions that were opened with the old one.
    if store.meta_get(CREDENTIAL_KEY) != credential:  # also when none is stored yet: nothing proves those sessions
        ended = store.sessions_clear()
        if ended:
            log.warning("the password or the signing secret is not the one the open sessions were made with: %d session(s) ended", ended)
    store.meta_set(CREDENTIAL_KEY, credential)

    def known_browser(request: Request) -> bool:
        raw = request.cookies.get(known_cookie, "")
        if not raw or len(raw) > 256:
            return False
        try:
            return known_codec.loads(raw, max_age=KNOWN_BROWSER_SECONDS) == 1
        except BadSignature:
            return False

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if settings.generated_secret:
            log.warning("SESSION_SECRET not set: a random one was generated under %s", settings.data_dir)
        if not settings.trusted_proxies:
            log.warning("TRUSTED_PROXIES is empty: forwarding headers are ignored, the TCP peer counts as the client")
        if not settings.cookie_secure:
            log.warning("COOKIE_SECURE=no: only use this on plain-HTTP test setups")
        if not settings.public_url:
            log.warning("PUBLIC_URL is not set: invitation links and QR codes take their address from the request's Host header")
        if not settings.list_token:
            log.warning("LIST_TOKEN is not set: every host in LIST_ALLOWED_NETWORKS can read the list at /ips.txt")
            if any(a.version == b.version and a.overlaps(b) for a in settings.trusted_proxies for b in settings.list_allowed_networks):
                log.warning(
                    "LIST_ALLOWED_NETWORKS includes a trusted proxy and no LIST_TOKEN is set: only the proxy's forwarding "
                    "headers keep /ips.txt from being read through it. Set LIST_TOKEN."
                )
        log.info("bunkerweb-whitelister %s listening, language=%s, api=%s", __version__, t.language, "on" if client.enabled else "off")
        for bad in policy_violations(store.list(), settings):
            log.warning(
                "stored entry %s (%s) no longer passes the current entry policy; it stays listed until it expires or is removed",
                bad.network,
                bad.label,
            )
        syncer.request_refresh()
        await syncer.start()
        if self_address.enabled:
            log.info("own address: checked every %d s with %s", settings.self_address_interval, ", ".join(settings.self_address_urls))
        await self_address.start()
        try:
            yield
        finally:
            await self_address.stop()
            await syncer.stop()
            await client.aclose()
            store.close()

    app = FastAPI(title="bunkerweb-whitelister", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    # No trailing-slash redirects: behind a TLS-terminating proxy they would point at http://.
    app.router.redirect_slashes = False
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.hsts)
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    app.state.settings = settings
    app.state.store = store
    app.state.client = client
    app.state.syncer = syncer
    app.state.self_address = self_address
    app.state.throttle = throttle

    env = Environment(
        loader=FileSystemLoader(BASE_DIR / "templates"), autoescape=select_autoescape(default=True), undefined=StrictUndefined
    )
    templates = Jinja2Templates(env=env)
    templates.env.globals.update(t=t, version=__version__, skins=SKINS, lang=t.language, default_skin=settings.default_skin)
    templates.env.filters["dt"] = lambda value: _fmt(value, tz, t("date.format"))
    templates.env.filters["day"] = lambda value: _fmt(value, tz, t("date.format_day"))

    # ------------------------------------------------------------ helpers

    silent_proxy = {"at": float("-inf")}

    def client_ip(request: Request) -> tuple[str | None, bool]:
        peer = request.client.host if request.client else None
        ip, via_proxy = resolve_client_ip(peer, _joined_headers(request), settings.trusted_proxies, settings.client_ip_header)
        if ip is None and via_proxy and time.monotonic() - silent_proxy["at"] >= 60:
            silent_proxy["at"] = time.monotonic()
            log.warning(
                "a request from the trusted proxy %s carried no usable client address in %s: it has no address, "
                "so login and invitation links refuse it (check CLIENT_IP_HEADER and that nobody but the proxy is in TRUSTED_PROXIES)",
                peer,
                settings.client_ip_header,
            )
        return (str(ip) if ip else None), via_proxy

    def current_session(request: Request) -> Session | None:
        session = codec.decode(request.cookies.get(cookie_name))
        if session is not None and not store.session_valid(session.sid, datetime.now(UTC)):
            return None
        return session

    def set_session_cookie(response: Response, session: Session | None) -> None:
        if session is None:
            response.delete_cookie(cookie_name, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
            return
        response.set_cookie(
            cookie_name,
            codec.encode(session),
            max_age=codec.max_age,
            path="/",
            secure=settings.cookie_secure,
            httponly=True,
            samesite="strict",
        )

    def redirect_with_flash(url: str, kind: str, text: str, link: str | None = None) -> RedirectResponse:
        response = RedirectResponse(url, status_code=303)
        payload = {"k": kind, "m": text}
        if link:
            payload["l"] = link
        response.set_cookie(
            flash_cookie,
            flash_codec.dumps(payload),
            max_age=60,
            path="/",
            secure=settings.cookie_secure,
            httponly=True,
            samesite="strict",
        )
        return response

    def pop_flash(request: Request, response: Response) -> dict[str, str] | None:
        raw = request.cookies.get(flash_cookie)
        if not raw:
            return None
        response.delete_cookie(flash_cookie, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
        try:
            data = flash_codec.loads(raw, max_age=60)
        except BadSignature:
            return None
        if isinstance(data, dict) and isinstance(data.get("m"), str):
            return {"kind": str(data.get("k", "info")), "text": data["m"], "link": data.get("l")}
        return None

    def same_origin(request: Request) -> bool:
        """Reject cross-site form posts even if a cookie slipped through."""
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site and fetch_site not in ("same-origin", "none"):
            return False
        origin = request.headers.get("origin")
        host = request.headers.get("host")
        if origin and host:
            try:
                parts = urlsplit(origin)
            except ValueError:
                return False
            if parts.netloc.lower() != host.lower():
                return False
            if settings.cookie_secure and parts.scheme != "https":
                return False  # the plain-http twin of this host is another origin
        return True

    def require_post(request: Request, csrf: str | None) -> Session | Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not same_origin(request) or not codec.check_csrf(session, csrf):
            return redirect_with_flash("/", "alert", t("error.csrf"))
        return session

    def remember(request: Request, action: str, network: str, label: str = "") -> None:
        """One line of on-page history; the audit log on stdout stays the full record."""
        ip, _ = client_ip(request)
        store.event_add(action, network, label, ip or "", datetime.now(UTC))

    def safe_next(raw: str | None) -> str:
        """Only a local path may be the post-login destination (no open redirect, no header games)."""
        if raw and raw.startswith("/") and not raw.startswith("//") and "\\" not in raw and len(raw) <= 512:
            return raw
        return "/"

    def prefill_from_query(request: Request, ip: str | None) -> dict[str, Any] | None:
        """``/?add=me&days=7&label=…`` pre-fills the form; nothing is saved until the person confirms."""
        q = request.query_params
        if "add" not in q:
            return None
        wanted = q.get("add", "")
        network = ip if wanted == "me" else wanted
        try:
            network = network_text(parse_network(network or "", settings))
        except ValidationError:
            network = ip or ""
        days = None
        raw_days = q.get("days", "")
        if len(raw_days) <= 4 and raw_days.isascii() and raw_days.isdecimal() and int(raw_days) in settings.duration_presets:
            days = int(raw_days)
        try:
            label = normalize_label(q.get("label", ""))
        except ValidationError:
            label = ""  # an over-long label in a link is dropped; the page still renders
        return {"network": network, "days": days, "label": label}

    def public_origin(request: Request) -> str:
        if settings.public_url:
            return settings.public_url
        scheme = "https" if settings.cookie_secure else request.url.scheme
        return f"{scheme}://{request.headers.get('host', request.url.netloc)}"

    def redeemer_network(ip_text: str | None) -> str | None:
        """The network an invite redemption stands for: the IPv4 address itself, for IPv6 the configured
        prefix (a /64 by default). ``None`` for an address a link must not list: an internal or shared one
        (many clients can stand behind it) or the proxy's own."""
        ip = parse_ip(ip_text) if ip_text else None
        if ip is None:
            return None
        if in_networks(ip, INVITE_REFUSED_NETWORKS) or in_networks(ip, settings.trusted_proxies):
            return None
        net = ipaddress.ip_network(ip if ip.version == 4 else f"{ip}/{settings.invite_prefix_v6}", strict=False)
        try:
            return network_text(parse_network(str(net), settings))
        except ValidationError:
            return None

    def invite_status(invite: Invite, net: str, now: datetime) -> tuple[str, Entry | None]:
        """What a link can do for the address it is opened from, and the entry that exists for it.

        ``removed``: the operator took an address this link had added off the list; the link cannot bring it
        back. ``exhausted``: the address is new to the link and the budget is spent (an entry the operator
        made is no reason to skip the budget). ``known``: the link added the address and it is still on
        the list. ``ready``: pressing the button adds it (or lengthens an entry that ends sooner).
        ``house``: the address is this instance's own connection, kept on the list automatically; a link
        does nothing for it and spends nothing.
        """
        seen = store.invite_address_state(invite.id, net)
        existing = store.find(net)
        active = existing is not None and (existing.expires_at is None or existing.expires_at > now)
        if active and existing.created_by == SELF_ORIGIN:
            return "house", existing
        if seen == "removed":
            return "removed", existing
        if seen is None and invite.remaining == 0:
            return "exhausted", existing
        if seen == "known" and active:
            return "known", existing
        return "ready", existing

    def invite_view(
        request: Request, invite: Invite | None, now: datetime, state: str, until: datetime | None = None, status_code: int = 200
    ) -> Response:
        ip, _ = client_ip(request)
        context = {
            "invite": invite,
            "state": state,
            "until": until,
            "client_ip": ip,
            "now": now,
            "remaining": invite.remaining if invite else None,
            "nonce": request.state.csp_nonce,
            "inline_css": inline_css,
            "wait_seconds": settings.invite_wait_seconds if state == "done" else 0,
            "origin": public_origin(request),
            "page_url": f"{public_origin(request)}{request.url.path}",
            "qr": None,
        }
        # A second device (the phone on mobile data) is a new address: offer the code only while the link
        # can still do something for one.
        if settings.invite_qr and invite is not None and state in ("ready", "known", "done") and invite.remaining != 0:
            context["qr"] = qr_code(context["page_url"])
        return templates.TemplateResponse(request, "invite.html", context, status_code=status_code)

    def list_fetched_at() -> datetime | None:
        raw = store.meta_get(LIST_FETCHED_KEY)
        try:
            return datetime.fromisoformat(raw) if raw else None
        except ValueError:
            return None

    def audit_event(request: Request, event: str, **data: Any) -> None:
        ip, _ = client_ip(request)
        audit.info(json.dumps({"event": event, "client": ip, "ts": datetime.now(UTC).isoformat(timespec="seconds"), **data}))

    async def refresh_after_change(request: Request) -> str | None:
        """Tell BunkerWeb now; on failure return the error text (the syncer retries)."""
        if not client.enabled:
            return None
        try:
            await client.trigger_refresh()
        except Exception:
            syncer.request_refresh()
            return client.status.last_error or "error"
        return None

    def api_state() -> tuple[str, str]:
        if not client.enabled:
            return "off", t("header.api_off")
        s = client.status
        if s.last_error:
            return "error", t("header.api_error", error=s.last_error[:24])
        if s.pending or s.last_success is None:
            return "pending", t("header.api_pending")
        return "ok", t("header.api_ok")

    def view_entries(now: datetime, fetched: datetime | None) -> list[dict[str, Any]]:
        rows = []
        for e in store.list():
            rows.append(
                {
                    "entry": e,
                    "auto": e.created_by == SELF_ORIGIN,
                    "forever": e.expires_at is None,
                    "expired": e.is_expired(now),
                    "confirmed": client.enabled and fetched is not None and fetched >= e.updated_at,
                    "due_soon": e.expires_at is not None and now < e.expires_at <= now + DUE_SOON,
                    "remaining_text": _remaining_text(t, e, now),
                    "rail": _rail_percent(e, now),
                    "extend_presets": [{"days": d, "new_end": _extend_from(e, now) + timedelta(days=d)} for d in settings.duration_presets],
                }
            )
        return rows

    def hero_note(ip: str | None, listed: Entry | None) -> str:
        """The sentence under the big address; also returned by /whoami so the page can refresh it."""
        if not ip:
            return t("hero.no_ip")
        if listed is None:
            return t("hero.not_listed")
        if listed.created_by == SELF_ORIGIN:
            return t("hero.listed_auto")
        if listed.expires_at is None:
            return t("hero.listed_forever")
        return t("hero.listed", until=_fmt(listed.expires_at, tz, t("date.format")))

    def listed_entry(ip_text: str | None, now: datetime) -> Entry | None:
        if not ip_text:
            return None
        ip = parse_ip(ip_text)
        if ip is None:
            return None
        for e in store.list():
            if e.is_expired(now):
                continue
            try:
                net = ipaddress.ip_network(e.network, strict=False)
            except ValueError:
                continue
            if net.version == ip.version and ip in net:
                return e
        return None

    def parse_duration(duration: str | None, until: str | None, now: datetime) -> datetime | None:
        if duration == "forever":
            return None
        if duration == "date":
            return expiry_from_date(until or "", now, settings, tz)
        try:
            days = int(duration or "")
        except ValueError as exc:
            raise ValidationError("error.duration_missing") from exc
        return expiry_from_days(days, now, settings)

    # ------------------------------------------------------------ routes

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        if not syncer.alive():
            return JSONResponse({"status": "error", "detail": "background sync loop stopped"}, status_code=503)
        return JSONResponse({"status": "ok"})

    sw_source = (BASE_DIR / "static" / "sw.js").read_text(encoding="utf-8").replace("__VERSION__", __version__)
    # The invitation page is the one page people reach without a login, and often without /static/ being
    # reachable for them: it carries the stylesheet inline (fonts fall back to system fonts if blocked).
    inline_css = (BASE_DIR / "static" / "app.css").read_text(encoding="utf-8").replace("url(fonts/", "url(/static/fonts/")

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker() -> Response:
        # Served from the root so its scope covers the whole app; the version in it retires old caches.
        return Response(sw_source, media_type="text/javascript; charset=utf-8")

    @app.get("/offline", response_class=HTMLResponse, include_in_schema=False)
    async def offline(request: Request) -> Response:
        return templates.TemplateResponse(request, "offline.html", {})

    @app.get("/ips.txt", include_in_schema=False)
    async def ips_txt(request: Request) -> Response:
        """The list BunkerWeb downloads. Only for direct requests from allowed networks."""
        peer = parse_ip(request.client.host) if request.client else None
        headers = dict(request.headers)
        token_ok = settings.list_token is None or _const_eq(request.query_params.get("token", ""), settings.list_token)
        forwarded = has_forwarding_headers(headers, settings.client_ip_header)
        if peer is None or forwarded or not in_networks(peer, settings.list_allowed_networks) or not token_ok:
            if peer is None or not in_networks(peer, settings.list_allowed_networks):
                reason = "network"
            elif forwarded:
                reason = "forwarded"
            else:
                reason = "token"
            list_denied["suppressed"] += 1
            if time.monotonic() - list_denied["at"] >= LIST_DENIED_LOG_SECONDS:
                audit_event(request, "list.denied", reason=reason, peer=str(peer) if peer else None, count=list_denied["suppressed"])
                list_denied.update(at=time.monotonic(), suppressed=0)
            return PlainTextResponse("forbidden\n", status_code=403)
        now = datetime.now(UTC)
        text = render_list(store.active_networks(now))
        store.meta_set(LIST_FETCHED_KEY, now.isoformat())  # "BunkerWeb last picked the list up at …"
        return PlainTextResponse(text, headers={"Cache-Control": "no-store"})

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_form(request: Request) -> Response:
        nxt = safe_next(request.query_params.get("next"))
        if current_session(request) is not None:
            return RedirectResponse(nxt, status_code=303)
        ip, _ = client_ip(request)
        return templates.TemplateResponse(
            request, "login.html", {"client_ip": ip, "error": None, "session_hours": settings.session_hours, "next": nxt}
        )

    @app.post("/login", include_in_schema=False)
    async def login(request: Request, password: str = Form(default=""), next_url: str = Form(default="", alias="next")) -> Response:
        if not same_origin(request):
            # a browser-labelled cross-site post is never a real attempt: refuse without counting it
            return PlainTextResponse("forbidden", status_code=403)
        ip, _ = client_ip(request)
        key = throttle_key(parse_ip(ip)) if ip else None
        if key is None:
            audit_event(request, "login.no_client_ip")
            return PlainTextResponse("forbidden", status_code=403)
        known = known_browser(request)
        if known:
            # A browser that proved the password before is counted apart from everybody else on its
            # address: strangers sharing the address cannot lock it out, its own failures still do.
            key = "known:" + key
        wait = throttle.retry_after(key, skip_global=known)
        ctx = {"client_ip": ip, "session_hours": settings.session_hours, "next": safe_next(next_url)}
        if wait:
            audit_event(request, "login.locked", retry_after=wait)
            return templates.TemplateResponse(request, "login.html", {**ctx, "error": t("login.locked", seconds=wait)}, status_code=429)
        if hash_slots.locked():
            # more password checks in flight than we are willing to spend CPU on
            return templates.TemplateResponse(request, "login.html", {**ctx, "error": t("login.locked", seconds=5)}, status_code=429)
        async with hash_slots:
            ok = await run_in_threadpool(checker.check, password)
        if not ok:
            throttle.record_failure(key)
            if known:
                # ... and for the address itself, so dropping the marker does not buy a second set of tries
                throttle.record_failure(key.removeprefix("known:"))
            lock = throttle.retry_after(key, skip_global=known)  # what this very browser now waits
            audit_event(request, "login.failed", lock_seconds=lock)
            error = t("login.locked", seconds=lock) if lock else t("login.failed")
            return templates.TemplateResponse(request, "login.html", {**ctx, "error": error}, status_code=401)
        throttle.record_success(key)
        audit_event(request, "login.ok")
        session = codec.new()
        store.sessions_purge(datetime.now(UTC))
        store.session_add(session.sid, datetime.now(UTC) + timedelta(seconds=codec.max_age))
        response = RedirectResponse(safe_next(next_url), status_code=303)
        set_session_cookie(response, session)
        response.set_cookie(
            known_cookie,
            known_codec.dumps(1),
            max_age=KNOWN_BROWSER_SECONDS,
            path="/",
            secure=settings.cookie_secure,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.post("/logout", include_in_schema=False)
    async def logout(request: Request, csrf_token: str = Form(default="", alias="_csrf")) -> Response:
        session = current_session(request)
        response = RedirectResponse("/login", status_code=303)
        if session is not None and codec.check_csrf(session, csrf_token):
            audit_event(request, "logout")
            store.session_delete(session.sid)
            set_session_cookie(response, None)
        return response

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index(request: Request) -> Response:
        session = current_session(request)
        if session is None:
            target = "/login"
            if request.url.query:
                target += "?next=" + quote("/?" + request.url.query, safe="")
            return RedirectResponse(target, status_code=303)
        now = datetime.now(UTC)
        ip, _ = client_ip(request)
        fetched = list_fetched_at()
        rows = view_entries(now, fetched)
        state, state_text = api_state()
        listed = listed_entry(ip, now)
        context = {
            "csrf": session.csrf,
            "nonce": request.state.csp_nonce,
            "client_ip": ip,
            "listed": listed,
            "listed_auto": bool(listed and listed.created_by == SELF_ORIGIN),
            "self_status": self_address.status if self_address.enabled else None,
            "listed_confirmed": bool(listed and client.enabled and fetched is not None and fetched >= listed.updated_at),
            "quick_extend_days": QUICK_EXTEND_DAYS if QUICK_EXTEND_DAYS in settings.duration_presets else settings.duration_presets[0],
            "prefill": prefill_from_query(request, ip),
            "hero_note": hero_note(ip, listed),
            "history": store.events_recent(HISTORY_ROWS),
            "invites": [{"invite": i, "addresses": store.invite_addresses(i.id)} for i in store.invites_open(now)],
            "invite_link_days": INVITE_LINK_DAYS,
            "invite_address_choices": INVITE_ADDRESS_CHOICES,
            "new_invite_link": None,
            "list_fetched_at": fetched,
            "entries": rows,
            "now": now,
            "presets": settings.duration_presets,
            "preset_ends": {d: now + timedelta(days=d) for d in settings.duration_presets},
            "default_preset": settings.duration_presets[min(2, len(settings.duration_presets) - 1)],
            "stats": {
                "active": sum(1 for r in rows if not r["expired"]),
                "due_soon": sum(1 for r in rows if r["due_soon"]),
                "forever": sum(1 for r in rows if r["forever"]),
                "expired": sum(1 for r in rows if r["expired"]),
            },
            "api_state": state,
            "api_state_text": state_text,
            "list_url": _public_url(settings.whitelist_url) if settings.whitelist_url else "/ips.txt",
            "api_enabled": client.enabled,
            "min_date": now.astimezone(tz).strftime("%Y-%m-%d"),
            "flash": None,
        }
        response = templates.TemplateResponse(request, "index.html", context)
        flash = pop_flash(request, response)
        if flash:
            context["flash"] = flash
            context["new_invite_link"] = flash.get("link")
            response = templates.TemplateResponse(request, "index.html", context)
            response.delete_cookie(flash_cookie, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
        return response

    @app.post("/entries", include_in_schema=False)
    async def add_entry(
        request: Request,
        network: str = Form(default=""),
        label: str = Form(default=""),
        duration: str = Form(default=""),
        until: str = Form(default=""),
        csrf_token: str = Form(default="", alias="_csrf"),
    ) -> Response:
        session = require_post(request, csrf_token)
        if isinstance(session, Response):
            return session
        now = datetime.now(UTC)
        try:
            net = parse_network(network, settings)
            text = network_text(net)
            clean_label = normalize_label(label)
            expires = parse_duration(duration, until, now)
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        ip, _ = client_ip(request)
        try:
            entry = store.upsert(text, clean_label, expires, now, created_by=ip or "")
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        store.invite_forget_removal(entry.network)  # listed by hand again: links may renew it once more
        audit_event(request, "entry.add", network=entry.network, label=entry.label, expires_at=_iso(entry.expires_at))
        remember(request, "add", entry.network, entry.label)
        sync_error = await refresh_after_change(request)
        if sync_error:
            return redirect_with_flash("/", "alert", t("flash.sync_failed", error=sync_error))
        if entry.expires_at is None:
            return redirect_with_flash("/", "info", t("flash.added_forever", network=entry.network))
        return redirect_with_flash("/", "info", t("flash.added", network=entry.network, until=_fmt(entry.expires_at, tz, t("date.format"))))

    @app.post("/entries/{entry_id}/extend", include_in_schema=False)
    async def extend_entry(
        request: Request,
        entry_id: int,
        duration: str = Form(default=""),
        until: str = Form(default=""),
        csrf_token: str = Form(default="", alias="_csrf"),
    ) -> Response:
        session = require_post(request, csrf_token)
        if isinstance(session, Response):
            return session
        entry = store.get(entry_id)
        if entry is None:
            return redirect_with_flash("/", "alert", t("error.not_found"))
        if entry.created_by == SELF_ORIGIN:
            return redirect_with_flash("/", "alert", t("error.auto_entry"))
        now = datetime.now(UTC)
        try:
            parse_network(entry.network, settings)  # the stored row must still satisfy the current policy
            if duration == "forever":
                new_end = None
            elif duration == "date":
                new_end = expiry_from_date(until, now, settings, tz)
            else:
                try:
                    days = int(duration)
                except ValueError as exc:
                    raise ValidationError("error.duration_missing") from exc
                if not 1 <= days <= settings.max_days:
                    raise ValidationError("error.days_out_of_range", max=settings.max_days)
                new_end = _extend_from(entry, now) + timedelta(days=days)
                if new_end > now + timedelta(days=settings.max_days):
                    raise ValidationError("error.days_out_of_range", max=settings.max_days)
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        updated = store.set_expiry(entry_id, new_end, now)
        if updated is None:
            return redirect_with_flash("/", "alert", t("error.not_found"))
        audit_event(request, "entry.extend", network=updated.network, expires_at=_iso(updated.expires_at))
        remember(request, "extend", updated.network, updated.label)
        sync_error = await refresh_after_change(request)
        if sync_error:
            return redirect_with_flash("/", "alert", t("flash.sync_failed", error=sync_error))
        if updated.expires_at is None:
            return redirect_with_flash("/", "info", t("flash.extended_forever", network=updated.network))
        return redirect_with_flash(
            "/", "info", t("flash.extended", network=updated.network, until=_fmt(updated.expires_at, tz, t("date.format")))
        )

    @app.post("/entries/{entry_id}/delete", include_in_schema=False)
    async def delete_entry(request: Request, entry_id: int, csrf_token: str = Form(default="", alias="_csrf")) -> Response:
        session = require_post(request, csrf_token)
        if isinstance(session, Response):
            return session
        entry = store.get(entry_id)
        if entry is not None and entry.created_by == SELF_ORIGIN:
            return redirect_with_flash("/", "alert", t("error.auto_entry"))
        if entry is None or not store.delete(entry_id):
            return redirect_with_flash("/", "alert", t("error.not_found"))
        audit_event(request, "entry.delete", network=entry.network)
        remember(request, "delete", entry.network, entry.label)
        sync_error = await refresh_after_change(request)
        if sync_error:
            return redirect_with_flash("/", "alert", t("flash.sync_failed", error=sync_error))
        return redirect_with_flash("/", "info", t("flash.removed", network=entry.network))

    @app.post("/invites", include_in_schema=False)
    async def create_invite(
        request: Request,
        name: str = Form(default=""),
        access_days: str = Form(default=""),
        link_days: str = Form(default=""),
        max_addresses: str = Form(default=""),
        csrf_token: str = Form(default="", alias="_csrf"),
    ) -> Response:
        session = require_post(request, csrf_token)
        if isinstance(session, Response):
            return session
        now = datetime.now(UTC)
        try:
            clean_name = normalize_label(name)
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        if not clean_name:
            return redirect_with_flash("/", "alert", t("invite.name_missing"))
        try:
            days = int(access_days)
            if not 1 <= days <= settings.max_days:
                raise ValueError
            link = int(link_days)
            if link not in INVITE_LINK_DAYS:
                raise ValueError
            budget = int(max_addresses)
            if not 0 <= budget <= 1000:
                raise ValueError
        except ValueError:
            return redirect_with_flash("/", "alert", t("error.duration_missing"))
        token = secrets.token_urlsafe(24)
        ip, _ = client_ip(request)
        try:
            invite = store.invite_create(_token_hash(token), clean_name, now + timedelta(days=link), days, budget, now, created_by=ip or "")
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        audit_event(
            request,
            "invite.create",
            invite=invite.id,
            name=invite.name,
            valid_until=_iso(invite.valid_until),
            access_days=days,
            max_addresses=budget,
        )
        store.event_add("invite_create", "", invite.name, ip or "", now)
        url = f"{public_origin(request)}/i/{token}"
        return redirect_with_flash("/", "info", t("invite.created", name=invite.name), link=url)

    @app.post("/invites/{invite_id}/revoke", include_in_schema=False)
    async def revoke_invite(request: Request, invite_id: int, csrf_token: str = Form(default="", alias="_csrf")) -> Response:
        session = require_post(request, csrf_token)
        if isinstance(session, Response):
            return session
        now = datetime.now(UTC)
        invite = store.invite_revoke(invite_id, now)
        if invite is None:
            return redirect_with_flash("/", "alert", t("error.not_found"))
        audit_event(request, "invite.revoke", invite=invite.id, name=invite.name)
        remember(request, "invite_revoke", "", invite.name)
        return redirect_with_flash("/", "info", t("invite.revoked", name=invite.name))

    def open_invite(request: Request, token: str) -> tuple[Invite | None, Response | None]:
        """Look the token up with the same lockout discipline as a password; never reveal why a link failed."""
        ip, _ = client_ip(request)
        key = throttle_key(parse_ip(ip)) if ip else None
        if key is None:
            return None, PlainTextResponse("forbidden", status_code=403)
        invite = store.invite_by_hash(_token_hash(token)) if 20 <= len(token) <= 64 else None
        if invite is None or not invite.is_open(datetime.now(UTC)):
            # Only wrong tokens are throttled. A valid link passes even while its address is locked:
            # otherwise anybody sharing that address could keep a guest out with a few bad requests.
            if invite_throttle.retry_after(key):
                return None, PlainTextResponse("too many attempts, try again later", status_code=429)
            invite_throttle.record_failure(key)
            audit_event(request, "invite.unknown_or_closed")
            return None, invite_view(request, None, datetime.now(UTC), "closed", status_code=404)
        return invite, None

    og_image = BASE_DIR / "static" / f"og-invite-{t.language}.png"
    if not og_image.exists():
        og_image = BASE_DIR / "static" / "og-invite-en.png"

    @app.get("/i/og.png", include_in_schema=False)
    async def invite_preview_image() -> Response:
        """Preview card for messengers; lives under /i/ so the same exemption that admits guests admits crawlers."""
        return Response(og_image.read_bytes(), media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/i/{token}", response_class=HTMLResponse, include_in_schema=False)
    async def invite_page(request: Request, token: str) -> Response:
        """Shows what the link does and a button. A GET never changes anything: mail scanners and link previews fetch URLs."""
        invite, refusal = open_invite(request, token)
        if refusal is not None:
            return refusal
        now = datetime.now(UTC)
        ip, _ = client_ip(request)
        net = redeemer_network(ip)
        if net is None:
            return invite_view(request, invite, now, "no_address")
        state, existing = invite_status(invite, net, now)
        return invite_view(request, invite, now, state, until=existing.expires_at if existing else None)

    def redeem_step(invite: Invite, net: str, now: datetime) -> tuple[str, int] | tuple[Entry, bool, bool]:
        """The part of a redemption that reads and writes the store, as one atomic step (no ``await`` in here).
        Returns ``(state, status)`` when nothing is to be done, else ``(entry, changed, is_new)``."""
        try:
            with store.atomic():
                invite = store.invite_get(invite.id) or invite  # the budget as it is now, inside the step
                state, existing = invite_status(invite, net, now)
                if state in ("removed", "exhausted"):
                    return state, 409
                if state == "house":
                    return state, 200
                # the period the link was made with, but never more than the limit that applies today
                expires = now + timedelta(days=min(invite.access_days, settings.max_days))
                # A link only ever adds: an entry the operator made (another label, a longer or permanent period)
                # is left as it is, and a renewal that would gain less than an hour changes nothing at all.
                changed = False
                if existing is not None and existing.created_by == SELF_ORIGIN:
                    # a lapsed automatic entry (the connection has another address by now): the link takes it
                    # over, otherwise the next automatic check would cut the guest's period back to a day
                    entry = store.upsert(net, invite.name, expires, now, created_by=f"invite:{invite.name}")
                    changed = True
                elif existing is None:
                    if not store.has_room_for_invite():
                        log.warning("invite %s: the list is nearly full, links add no new addresses", invite.name)
                        return "failed", 503
                    entry = store.upsert(net, invite.name, expires, now, created_by=f"invite:{invite.name}")
                    changed = True
                elif existing.expires_at is not None and existing.expires_at + INVITE_RENEWAL_GAIN <= expires:
                    updated = store.set_expiry(existing.id, expires, now)
                    if updated is None:  # removed by the operator a moment ago
                        return "failed", 503
                    entry, changed = updated, True
                else:
                    entry = existing
                is_new = store.invite_touch_address(invite.id, net, now)
                return entry, changed, is_new
        except ValidationError as exc:
            log.warning("invite %s: address %s could not be added: %s", invite.name, net, exc.key)
            return "failed", 503

    @app.post("/i/{token}", response_class=HTMLResponse, include_in_schema=False)
    async def invite_redeem(request: Request, token: str) -> Response:
        if not same_origin(request):
            return PlainTextResponse("forbidden", status_code=403)
        invite, refusal = open_invite(request, token)
        if refusal is not None:
            return refusal
        now = datetime.now(UTC)
        ip, _ = client_ip(request)
        net = redeemer_network(ip)
        if net is None:
            return invite_view(request, invite, now, "no_address", status_code=400)
        # Check and write are one step: no other request (or process) gets in between, so two redemptions
        # cannot both pass the budget or the reserve, and a failure leaves nothing half-written.
        outcome = redeem_step(invite, net, now)
        if isinstance(outcome, tuple) and len(outcome) == 2:
            state, status_code = outcome
            return invite_view(request, store.invite_get(invite.id) or invite, now, state, status_code=status_code)
        entry, changed, is_new = outcome
        audit_event(
            request,
            "invite.redeem",
            invite=invite.id,
            name=invite.name,
            network=net,
            new_address=is_new,
            changed=changed,
            expires_at=_iso(entry.expires_at),
        )
        if changed:
            store.event_add("invite_redeem" if is_new else "invite_refresh", net, invite.name, ip or "", now)
            sync_error = await refresh_after_change(request)
            if sync_error:
                log.warning("invite redeemed but BunkerWeb refresh failed: %s", sync_error)
        invite = store.invite_get(invite.id) or invite
        return invite_view(request, invite, now, "done", until=entry.expires_at)

    @app.get("/whoami", include_in_schema=False)
    async def whoami(request: Request) -> Response:
        """The address this request arrives from, resolved exactly like the page does it. The page's
        "check my address again" button calls this after a network change; nothing is cached."""
        no_store = {"Cache-Control": "no-store"}
        if current_session(request) is None:
            return JSONResponse({"error": "login"}, status_code=401, headers=no_store)
        now = datetime.now(UTC)
        ip, _ = client_ip(request)
        listed = listed_entry(ip, now)
        return JSONResponse(
            {"ip": ip, "listed": listed is not None, "note": hero_note(ip, listed), "at": now.isoformat(timespec="seconds")},
            headers=no_store,
        )

    @app.get("/export", include_in_schema=False)
    async def export_entries(request: Request) -> Response:
        session = current_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        now = datetime.now(UTC)
        payload = {
            "format": "bunkerweb-whitelister/1",
            "exported_at": now.isoformat(timespec="seconds"),
            "entries": [
                {"network": e.network, "label": e.label, "expires_at": _iso(e.expires_at), "created_at": _iso(e.created_at)}
                for e in store.list()
                if e.created_by != SELF_ORIGIN  # the automatic entry belongs to this connection, not to a backup
            ],
        }
        audit_event(request, "export", count=len(payload["entries"]))
        name = f"whitelist-{now.astimezone(tz).strftime('%Y%m%d-%H%M')}.json"
        return Response(
            json.dumps(payload, indent=2) + "\n",
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
        )

    @app.post("/import", include_in_schema=False)
    async def import_entries(request: Request) -> Response:
        # The session comes first: nobody without one gets a body of this size parsed.
        if current_session(request) is None:
            return RedirectResponse("/login", status_code=303)
        form = await request.form()
        csrf_token, file = form.get("_csrf"), form.get("file")
        session = require_post(request, csrf_token if isinstance(csrf_token, str) else "")
        if isinstance(session, Response):
            return session
        if not isinstance(file, UploadFile):
            return redirect_with_flash("/", "alert", t("import.invalid"))
        raw = await file.read(MAX_IMPORT_BODY + 1)
        if len(raw) > MAX_IMPORT_BODY:
            return redirect_with_flash("/", "alert", t("import.too_large"))
        try:
            data = json.loads(raw.decode("utf-8"))
            items = data["entries"] if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise ValueError("entries must be a list")
        except (ValueError, KeyError, UnicodeDecodeError):
            return redirect_with_flash("/", "alert", t("import.invalid"))
        now = datetime.now(UTC)
        ip, _ = client_ip(request)
        planned: list[tuple[str, str, datetime | None]] = []
        skipped = 0
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("network"), str):
                return redirect_with_flash("/", "alert", t("import.invalid"))
            try:
                text = network_text(parse_network(item["network"], settings))
                label = normalize_label(str(item.get("label") or ""))
                expires = _parse_import_expiry(item.get("expires_at"), now, settings.max_days)
            except ValidationError as exc:
                return redirect_with_flash(
                    "/", "alert", t("import.rejected", network=str(item.get("network"))[:48], reason=t(exc.key, **exc.params))
                )
            if expires is not None and expires <= now:
                skipped += 1  # already over: nothing to restore
                continue
            current = store.find(text)
            if current is not None and current.created_by == SELF_ORIGIN and not current.is_expired(now):
                skipped += 1  # the automatic entry is not an import's to change
                continue
            planned.append((text, label, expires))
        try:
            with store.atomic():  # all of the file or none of it
                for text, label, expires in planned:
                    store.upsert(text, label, expires, now, created_by=ip or "")
                    store.invite_forget_removal(text)
                    store.event_add("import", text, label, ip or "", now)
        except ValidationError as exc:
            return redirect_with_flash("/", "alert", t(exc.key, **exc.params))
        audit_event(request, "import", count=len(planned), skipped=skipped)
        sync_error = await refresh_after_change(request) if planned else None
        if sync_error:
            return redirect_with_flash("/", "alert", t("flash.sync_failed", error=sync_error))
        return redirect_with_flash("/", "info", t("import.done", count=len(planned), skipped=skipped))

    return app


# ---------------------------------------------------------------- small helpers


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_import_expiry(raw: object, now: datetime, max_days: int) -> datetime | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise ValidationError("error.date_invalid")
    try:
        value = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError("error.date_invalid") from exc
    value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if value > now + timedelta(days=max_days):
        raise ValidationError("error.days_out_of_range", max=max_days)
    return value


def _joined_headers(request: Request) -> dict[str, str]:
    """Header map where repeated headers are joined with commas (first-wins would let a client-sent duplicate through)."""
    out: dict[str, str] = {}
    for key, value in request.headers.items():
        out[key] = f"{out[key]}, {value}" if key in out else value
    return out


QR_QUIET_ZONE = 4  # modules of white around the code; scanners need them, above all on a dark page


def qr_code(text: str) -> dict[str, Any] | None:
    """The QR code for ``text`` as one SVG path (drawn by the template, no image request, no script)."""
    if len(text) > QR_MAX_TEXT:
        return None
    try:
        matrix = segno.make(text, error="m", micro=False).matrix
    except ValueError:  # includes segno.DataOverflowError
        return None  # longer than a code can hold: the page simply shows none
    runs: list[str] = []
    for y, row in enumerate(matrix):
        x = 0
        while x < len(row):
            if not row[x]:
                x += 1
                continue
            start = x
            while x < len(row) and row[x]:
                x += 1
            runs.append(f"M{start + QR_QUIET_ZONE} {y + QR_QUIET_ZONE}h{x - start}v1h-{x - start}z")
    return {"size": len(matrix) + 2 * QR_QUIET_ZONE, "path": "".join(runs)}


def _public_url(url: str) -> str:
    """The list URL without its query string: the footer must not show LIST_TOKEN."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return parts._replace(query="", fragment="").geturl()


def _timezone() -> ZoneInfo:
    import os

    name = os.environ.get("TZ", "UTC") or "UTC"
    try:
        return ZoneInfo(name)
    except Exception:
        log.warning("TZ=%r is unknown, falling back to UTC", name)
        return ZoneInfo("UTC")


def _fmt(value: datetime | None, tz: ZoneInfo, fmt: str) -> str:
    if value is None:
        return ""
    return value.astimezone(tz).strftime(fmt)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def _const_eq(a: str, b: str) -> bool:
    import hmac

    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _extend_from(entry: Entry, now: datetime) -> datetime:
    """Extensions count from the current end; expired or endless entries count from now."""
    if entry.expires_at is None or entry.expires_at <= now:
        return now
    return entry.expires_at


def _remaining_text(t: Translator, entry: Entry, now: datetime) -> str:
    remaining = entry.remaining(now)
    if remaining is None or remaining.total_seconds() <= 0:
        return ""
    minutes = int(remaining.total_seconds() // 60)
    if minutes >= 60 * 24:
        return t.plural("list.remaining_days", minutes // (60 * 24))
    if minutes >= 60:
        return t.plural("list.remaining_hours", minutes // 60)
    return t("list.remaining_minutes", count=max(minutes, 1))


def _rail_percent(entry: Entry, now: datetime) -> int:
    if entry.expires_at is None or entry.expires_at <= now:
        return 0
    total = (entry.expires_at - entry.created_at).total_seconds()
    left = (entry.expires_at - now).total_seconds()
    if total <= 0:
        return 100
    return max(4, min(100, round(100 * left / total)))


__all__ = ["create_app", "time"]
