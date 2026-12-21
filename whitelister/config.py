"""Configuration from environment variables.

Every setting can also be supplied as ``<NAME>_FILE`` pointing to a file
(Docker secrets). The file variant wins over the plain variable.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Addresses a guest link never lists: behind each of them any number of clients can stand, so one
# redemption would unlock strangers. Private and carrier-NAT ranges, link-local, loopback, and the
# IPv6 ranges that carry an IPv4 address in their low bits (tunnels and translators).
INVITE_REFUSED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "::/127",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
    )
)

PRIVATE_NETWORKS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)


PLACEHOLDER_SECRETS = frozenset({"change-me-to-at-least-12-characters", "change-me-too", "change-me-list-token"})


class ConfigError(RuntimeError):
    pass


def _read(name: str, default: str | None = None) -> str | None:
    """Read ``NAME_FILE`` (Docker secret) first, then ``NAME``."""
    file_var = os.environ.get(f"{name}_FILE")
    if file_var:
        try:
            return Path(file_var).read_text(encoding="utf-8").strip()
        except OSError as exc:  # pragma: no cover - depends on the host
            raise ConfigError(f"{name}_FILE: cannot read {file_var}: {exc}") from exc
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip()


def _bool(name: str, default: bool) -> bool:
    raw = _read(name)
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered in {"1", "yes", "true", "on"}:
        return True
    if lowered in {"0", "no", "false", "off"}:
        return False
    raise ConfigError(f"{name}: expected yes/no, got {raw!r}")


def _int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = _read(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name}: expected an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name}: must be between {minimum} and {maximum}")
    return value


def _networks(name: str, default: tuple[str, ...]) -> tuple[IPNetwork, ...]:
    raw = _read(name)
    items = default if raw is None else tuple(p for p in raw.replace(",", " ").split() if p)
    out: list[IPNetwork] = []
    for item in items:
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ConfigError(f"{name}: {item!r} is not an IP network") from exc
    return tuple(out)


def _presets(name: str, default: str) -> tuple[int, ...]:
    raw = _read(name, default) or default
    out: list[int] = []
    for part in raw.replace(",", " ").split():
        try:
            days = int(part)
        except ValueError as exc:
            raise ConfigError(f"{name}: {part!r} is not a number of days") from exc
        if not 1 <= days <= 3650:
            raise ConfigError(f"{name}: {days} days is out of range (1-3650)")
        out.append(days)
    if not out:
        raise ConfigError(f"{name}: at least one preset is required")
    return tuple(out)


@dataclass(frozen=True)
class Settings:
    # Who may log in
    password: str | None
    password_hash: str | None
    session_secret: bytes
    session_hours: int
    login_max_failures: int
    login_lock_seconds: int
    login_global_budget: int  # wrong passwords per minute from everybody together before the login closes for a minute; 0 = no shared lock

    # Where requests come from
    trusted_proxies: tuple[IPNetwork, ...]
    client_ip_header: str
    cookie_secure: bool
    public_url: str | None  # absolute origin for links sent to other people; derived from the request when unset
    invite_wait_seconds: int  # countdown shown after a redemption while BunkerWeb picks the list up; 0 = none
    invite_prefix_v6: int  # how much of an IPv6 address a link lists (64 = the usual home network)
    invite_qr: bool  # QR code of the link beside the invitation, to open it on a second device
    hsts: bool

    # Who may fetch the plain list
    list_allowed_networks: tuple[IPNetwork, ...]
    list_token: str | None

    # Entry rules
    duration_presets: tuple[int, ...]
    max_days: int
    expired_retention_days: int
    min_prefix_v4: int
    min_prefix_v6: int
    allow_private: bool

    # BunkerWeb API
    bw_api_url: str | None
    bw_api_username: str | None
    bw_api_password: str | None
    bw_api_token: str | None
    bw_api_verify_tls: bool
    whitelist_url: str | None
    sync_debounce_seconds: int

    # Own address (the connection this instance runs on)
    self_address: bool
    self_address_urls: tuple[str, ...]
    self_address_interval: int
    self_address_label: str | None
    sync_timeout_seconds: int

    # Misc
    data_dir: Path
    language: str
    default_skin: str
    listen_host: str
    listen_port: int
    log_level: str
    generated_secret: bool = field(default=False)

    @property
    def api_enabled(self) -> bool:
        return bool(self.bw_api_url)


# Three independent operators; an address is only taken when all answering services name the same one.
SELF_ADDRESS_URLS = "https://api.ipify.org https://icanhazip.com https://checkip.amazonaws.com"


def load_settings(env_data_dir: str | None = None) -> Settings:
    data_dir = Path(_read("DATA_DIR", env_data_dir or "/data") or "/data")

    password = _read("WHITELISTER_PASSWORD")
    password_hash = _read("WHITELISTER_PASSWORD_HASH")
    if not password and not password_hash:
        raise ConfigError("Set WHITELISTER_PASSWORD or WHITELISTER_PASSWORD_HASH (or the _FILE variants).")
    if password and password_hash:
        raise ConfigError("Set either WHITELISTER_PASSWORD or WHITELISTER_PASSWORD_HASH, not both.")
    if password_hash:
        from .security import valid_password_hash

        if not valid_password_hash(password_hash):
            raise ConfigError("WHITELISTER_PASSWORD_HASH is not a hash made by `python -m whitelister.hashpw` (pbkdf2_sha256$...).")
    if password and len(password) < 12:
        raise ConfigError("WHITELISTER_PASSWORD must be at least 12 characters long.")
    if password and password in PLACEHOLDER_SECRETS:
        raise ConfigError("WHITELISTER_PASSWORD still holds the placeholder from .env.example; choose your own.")

    generated = False
    secret_raw = _read("SESSION_SECRET")
    if secret_raw:
        if len(secret_raw) < 32:
            raise ConfigError("SESSION_SECRET must be at least 32 characters long.")
        session_secret = secret_raw.encode("utf-8")
    else:
        session_secret, generated = _load_or_create_secret(data_dir / "session.key")

    public_url = (_read("PUBLIC_URL") or "").rstrip("/") or None
    if public_url and not public_url.startswith(("http://", "https://")):
        raise ConfigError("PUBLIC_URL must start with http:// or https://")
    bw_api_url = _read("BW_API_URL")
    if bw_api_url:
        bw_api_url = bw_api_url.rstrip("/")
        if not bw_api_url.startswith(("http://", "https://")):
            raise ConfigError("BW_API_URL must start with http:// or https://")
    bw_api_token = _read("BW_API_TOKEN")
    bw_api_username = _read("BW_API_USERNAME")
    bw_api_password = _read("BW_API_PASSWORD")
    if bw_api_password in PLACEHOLDER_SECRETS:
        raise ConfigError("BW_API_PASSWORD still holds the placeholder from .env.example; choose your own.")
    if bw_api_url and not bw_api_token and not (bw_api_username and bw_api_password):
        raise ConfigError("BW_API_URL is set: provide BW_API_TOKEN or BW_API_USERNAME and BW_API_PASSWORD.")
    whitelist_url = _read("WHITELIST_URL")
    if bw_api_url and not whitelist_url:
        raise ConfigError("WHITELIST_URL is required when BW_API_URL is set (the URL BunkerWeb fetches the list from).")

    raw_proxies = _read("TRUSTED_PROXIES")
    if raw_proxies is None:
        raise ConfigError(
            "TRUSTED_PROXIES is not set. Name the networks of the reverse proxy (BunkerWeb) whose "
            "X-Forwarded-For may be trusted, or set TRUSTED_PROXIES=none when clients connect directly."
        )
    trusted_proxies = () if raw_proxies.lower() == "none" else _networks("TRUSTED_PROXIES", ())

    language = (_read("WHITELISTER_LANG", "en") or "en").lower()
    skin = (_read("WHITELISTER_SKIN", "auto") or "auto").lower()
    if skin not in {"auto", "dark", "amoled", "sunset", "light", "mint", "mango"}:
        raise ConfigError("WHITELISTER_SKIN must be one of auto, dark, amoled, sunset, light, mint, mango.")

    client_ip_header = (_read("CLIENT_IP_HEADER", "X-Forwarded-For") or "X-Forwarded-For").strip()

    list_token = _read("LIST_TOKEN") or None  # an empty value (e.g. an empty secret file) means "no token", never ""
    if list_token in PLACEHOLDER_SECRETS:
        raise ConfigError("LIST_TOKEN still holds the placeholder from .env.example; choose your own.")

    self_raw = (_read("SELF_ADDRESS", "off") or "off").lower()
    if self_raw in {"auto", "on", "yes", "true", "1"}:
        self_address = True
    elif self_raw in {"off", "no", "false", "0"}:
        self_address = False
    else:
        raise ConfigError(f"SELF_ADDRESS: expected off or auto, got {self_raw!r}")
    self_urls = tuple(u for u in (_read("SELF_ADDRESS_URLS") or SELF_ADDRESS_URLS).replace(",", " ").split() if u)
    self_hosts = set()
    for url in self_urls:
        try:
            parts = urlsplit(url)
            host, _port = parts.hostname, parts.port
        except ValueError as exc:
            raise ConfigError(f"SELF_ADDRESS_URLS: {url!r} is not a valid address") from exc
        if parts.scheme != "https" or not host or parts.username or parts.password:
            raise ConfigError(f"SELF_ADDRESS_URLS: {url!r} must be a plain https:// address")
        self_hosts.add(host.lower().rstrip("."))
    if not 2 <= len(self_urls) <= 5 or len(self_hosts) != len(self_urls):
        # two addresses on one host would be one operator answering twice
        raise ConfigError(
            "SELF_ADDRESS_URLS: name two to five services on different hosts (an address counts when two of them name it)"
        )

    return Settings(
        password=password,
        password_hash=password_hash,
        session_secret=session_secret,
        session_hours=_int("SESSION_HOURS", 12, minimum=1, maximum=24 * 30),
        login_max_failures=_int("LOGIN_MAX_FAILURES", 3, minimum=1, maximum=100),
        login_lock_seconds=_int("LOGIN_LOCK_SECONDS", 30, minimum=1, maximum=3600),
        login_global_budget=_int("LOGIN_GLOBAL_BUDGET", 0, minimum=0, maximum=100000),
        trusted_proxies=trusted_proxies,
        client_ip_header=client_ip_header,
        cookie_secure=_bool("COOKIE_SECURE", True),
        public_url=public_url,
        invite_wait_seconds=_int("INVITE_WAIT_SECONDS", 30, minimum=0, maximum=600),
        invite_prefix_v6=_int("INVITE_PREFIX_V6", 64, minimum=64, maximum=128),
        invite_qr=_bool("INVITE_QR", True),
        hsts=_bool("HSTS", False),
        list_allowed_networks=_networks("LIST_ALLOWED_NETWORKS", PRIVATE_NETWORKS),
        list_token=list_token,
        duration_presets=_presets("DURATION_PRESETS", "1 7 14 30"),
        max_days=_int("MAX_DAYS", 3650, minimum=1, maximum=36500),
        expired_retention_days=_int("EXPIRED_RETENTION_DAYS", 7, minimum=0, maximum=365),
        min_prefix_v4=_int("MIN_PREFIX_V4", 16, minimum=0, maximum=32),
        min_prefix_v6=_int("MIN_PREFIX_V6", 48, minimum=0, maximum=128),
        allow_private=_bool("ALLOW_PRIVATE", True),
        bw_api_url=bw_api_url,
        bw_api_username=bw_api_username,
        bw_api_password=bw_api_password,
        bw_api_token=bw_api_token,
        bw_api_verify_tls=_bool("BW_API_VERIFY_TLS", True),
        whitelist_url=whitelist_url,
        sync_debounce_seconds=_int("SYNC_DEBOUNCE_SECONDS", 3, minimum=0, maximum=300),
        sync_timeout_seconds=_int("SYNC_TIMEOUT_SECONDS", 10, minimum=1, maximum=120),
        self_address=self_address,
        self_address_urls=self_urls,
        self_address_interval=_int("SELF_ADDRESS_INTERVAL", 300, minimum=60, maximum=3600),
        self_address_label=_read("SELF_ADDRESS_LABEL"),
        data_dir=data_dir,
        language=language,
        default_skin=skin,
        listen_host=_read("LISTEN_HOST", "0.0.0.0") or "0.0.0.0",  # noqa: S104 - a container listens on all interfaces
        listen_port=_int("LISTEN_PORT", 8080, minimum=1, maximum=65535),
        log_level=(_read("LOG_LEVEL", "info") or "info").lower(),
        generated_secret=generated,
    )


def _load_or_create_secret(path: Path) -> tuple[bytes, bool]:
    try:
        existing = path.read_bytes().strip()
        if len(existing) >= 32:
            return existing, False
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    secret = secrets.token_urlsafe(48).encode("ascii")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secret)
    except OSError as exc:
        print(f"warning: cannot persist session secret at {path}: {exc}; sessions end on restart", file=sys.stderr)
    return secret, True
