"""Keeps the address of the connection this instance runs on (the home connection) on the list.

Off by default. When ``SELF_ADDRESS=auto``, the app asks a few independent "what is my address"
services over HTTPS which public IPv4 address its own requests leave from. Only when at least two
name the same address, and they are the majority of the answers, is that address taken: one wrong or compromised
service cannot put a foreign address on the list. The address gets one managed entry that runs
out after a day and is quietly lengthened by every successful check, so the entry goes away by
itself when the checks stop working. When the address changes, the new one is listed and the old
managed entry is removed at once: it now belongs to somebody else's connection.

The automation only ever touches the entry it made itself (``created_by == SELF_ORIGIN``). An
entry the operator made for the same address is left exactly as it is.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import httpx

from .entries import ValidationError, network_text, parse_network

if TYPE_CHECKING:
    from collections.abc import Callable

    from .config import Settings
    from .entries import EntryStore

log = logging.getLogger("whitelister.self")

SELF_ORIGIN = "self"  # entries.created_by of the managed entry
SELF_TTL = timedelta(days=1)  # the managed entry runs out this long after the last successful check
MAX_ANSWER_BYTES = 64  # an IPv4 address and a newline; anything longer is not an answer
MIN_ANSWERS = 2
# identity: the size cap must see the bytes as sent, not a small compressed body that inflates
ASK_HEADERS = {"Accept": "text/plain", "Accept-Encoding": "identity"}
ASK_DEADLINE = 10.0  # seconds one service gets in total, however slowly it drips


class AddressLookupError(Exception):
    """No address could be established. ``code`` names the reason for the page; the text is for the log."""

    def __init__(self, code: str, text: str) -> None:
        super().__init__(text)
        self.code = code


@dataclass
class SelfStatus:
    address: str | None = None  # the address of the last successful check
    last_ok: datetime | None = None
    last_attempt: datetime | None = None
    error: str | None = None  # reason code of the last failed check (no_answer, disagree, refused, full, internal)


def parse_answer(body: bytes) -> str | None:
    """The single public IPv4 address in a service's answer, or None."""
    try:
        text = body.decode("ascii").strip()
        ip = ipaddress.IPv4Address(text)
    except (UnicodeDecodeError, ValueError):
        return None
    # is_global excludes private, loopback, link-local, reserved and the carrier-NAT range 100.64.0.0/10
    return str(ip) if ip.is_global else None


class SelfAddress:
    def __init__(
        self,
        settings: Settings,
        store: EntryStore,
        label: str,
        on_change: Callable[[], None],
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.label = label
        self.on_change = on_change
        self.status = SelfStatus()
        self.enabled = settings.self_address
        self._client = client or httpx.AsyncClient(
            headers={"User-Agent": "bunkerweb-whitelister"},
            timeout=5.0,
            follow_redirects=False,
            trust_env=False,  # never through a proxy from the environment: its address is not this connection's
        )
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    async def _ask(self, url: str) -> str | None:
        """One service's answer; None for anything that is not exactly one public IPv4 address."""
        try:
            async with self._client.stream("GET", url, headers=ASK_HEADERS) as resp:
                if resp.status_code != 200 or resp.headers.get("content-encoding", "identity").lower() != "identity":
                    return None
                body = b""
                async for chunk in resp.aiter_bytes():  # no content encoding (checked above): these are the bytes as sent
                    body += chunk
                    if len(body) > MAX_ANSWER_BYTES:
                        return None
        except (httpx.HTTPError, httpx.InvalidURL):
            return None
        return parse_answer(body)

    async def _ask_in_time(self, url: str) -> str | None:
        try:
            return await asyncio.wait_for(self._ask(url), ASK_DEADLINE)
        except TimeoutError:
            return None

    async def lookup(self) -> str:
        """The address a clear majority of the answering services names. Raises AddressLookupError otherwise."""
        answers = await asyncio.gather(*(self._ask_in_time(url) for url in self.settings.self_address_urls))
        got = [a for a in answers if a is not None]
        if len(got) < MIN_ANSWERS:
            raise AddressLookupError("no_answer", f"{len(got)} of {len(answers)} services answered")
        address, votes = Counter(got).most_common(1)[0]
        # At least two services name it and they are more than half of those that answered. One service
        # alone can then neither put an address on the list nor keep the right one off it.
        if votes < MIN_ANSWERS or votes * 2 <= len(got):
            raise AddressLookupError("disagree", "the services named different addresses")
        if votes != len(got):
            odd = [url for url, a in zip(self.settings.self_address_urls, answers, strict=True) if a not in (None, address)]
            log.warning("own address: %s named another address than the other services", ", ".join(odd))
        return address

    async def check(self, now: datetime | None = None) -> bool:
        """Look the address up and bring the managed entry in line. True when the list changed."""
        async with self._lock:
            self.status.last_attempt = now or datetime.now(UTC)
            try:
                address = await self.lookup()
                now = now or datetime.now(UTC)  # after the lookup: the entry's state is judged as of now, not as of a while ago
                network = network_text(parse_network(address, self.settings))
            except AddressLookupError as exc:
                self.status.error = exc.code
                log.warning("own address: check failed: %s", exc)
                return False
            except ValidationError as exc:
                self.status.error = "refused"
                log.warning("own address: %s is refused by the entry rules (%s)", address, exc.key)
                return False
            try:
                changed = self._apply(network, now)
            except ValidationError as exc:
                self.status.error = "full"
                log.warning("own address: %s could not be listed (%s)", network, exc.key)
                return False
            self.status.address, self.status.last_ok, self.status.error = network, now, None
            if changed:
                self.on_change()
            return changed

    def _apply(self, network: str, now: datetime) -> bool:
        changed = False
        expires = now + SELF_TTL
        # First the entries for an address this connection no longer has: they belong to somebody else now,
        # and removing them first also frees their rows on a full list.
        for old in self.store.by_origin(SELF_ORIGIN):
            if old.network != network:
                self.store.delete(old.id, now, mark_removed=False)  # not an operator's removal: links keep no mark
                if not old.is_expired(now):
                    changed = True
                self.store.event_add("self_remove", old.network, old.label, "", now)
                log.info("own address: %s removed (the address changed)", old.network)
        current = self.store.find(network)
        if current is None or (current.created_by != SELF_ORIGIN and current.is_expired(now)):
            # nothing there, or a lapsed entry of somebody else that is off the list anyway: ours now
            self.store.upsert(network, self.label, expires, now, created_by=SELF_ORIGIN)
            self.store.event_add("self_add", network, self.label, "", now)
            log.info("own address: %s listed", network)
            changed = True
        elif current.created_by == SELF_ORIGIN:
            if current.is_expired(now):
                self.store.set_expiry(current.id, expires, now)  # back on the list: BunkerWeb must hear of it
                self.store.event_add("self_add", network, current.label, "", now)
                log.info("own address: %s listed again", network)
                changed = True
            else:
                self.store.extend_quietly(current.id, expires)
        # else: an active entry the operator (or a link) made for this address; it is theirs and stays as it is
        return changed

    def retire(self, now: datetime | None = None) -> int:
        """The automation is switched off: its entries go, so nothing stays listed that nobody keeps an eye on."""
        now = now or datetime.now(UTC)
        gone = self.store.by_origin(SELF_ORIGIN)
        for old in gone:
            self.store.delete(old.id, now, mark_removed=False)
            self.store.event_add("self_remove", old.network, old.label, "", now)
            log.info("own address: %s removed (SELF_ADDRESS is off)", old.network)
        return len(gone)

    async def _run(self) -> None:
        while True:
            try:
                await self.check()
            except Exception:
                # a storage or programming fault must not end the loop
                self.status.error = "internal"
                log.exception("own address: check failed unexpectedly")
            await asyncio.sleep(self.settings.self_address_interval)

    async def start(self) -> None:
        if self.enabled:
            self._task = asyncio.create_task(self._run(), name="whitelister-self-address")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: S110 - shutting down, nothing to report
                pass
        await self._client.aclose()
