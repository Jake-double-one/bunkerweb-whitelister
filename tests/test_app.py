from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from whitelister.bunkerweb import cache_file_name
from whitelister.config import ConfigError, load_settings

from .conftest import PASSWORD, login

PROXY_HEADERS = {"x-forwarded-for": "203.0.113.42"}


def run(coro):
    return asyncio.run(coro)


async def _client(app, peer="192.0.2.2"):
    transport = httpx.ASGITransport(app=app, client=(peer, 12345))
    return httpx.AsyncClient(transport=transport, base_url="http://whitelist.test", headers={"host": "whitelist.test"})


def csrf_of(html: str) -> str:
    match = re.search(r'name="_csrf" value="([0-9a-f]+)"', html)
    assert match, "csrf token missing"
    return match.group(1)


# ------------------------------------------------------------------ config


def test_config_requires_trusted_proxies_decision(env):
    env(TRUSTED_PROXIES=None)
    with pytest.raises(ConfigError):
        load_settings()
    env(TRUSTED_PROXIES="none")
    assert load_settings().trusted_proxies == ()


def test_config_requires_password(env):
    env(WHITELISTER_PASSWORD=None)
    with pytest.raises(ConfigError):
        load_settings()
    env(WHITELISTER_PASSWORD="short")
    with pytest.raises(ConfigError):
        load_settings()


def test_config_requires_api_credentials_and_list_url(env):
    env(BW_API_USERNAME=None, BW_API_PASSWORD=None)
    with pytest.raises(ConfigError):
        load_settings()
    env(BW_API_USERNAME=None, BW_API_PASSWORD=None, BW_API_TOKEN="tok", WHITELIST_URL=None)
    with pytest.raises(ConfigError):
        load_settings()


def test_config_reads_secret_files(env, tmp_path):
    secret = tmp_path / "pw"
    secret.write_text(PASSWORD + "\n")
    env(WHITELISTER_PASSWORD=None, WHITELISTER_PASSWORD_FILE=str(secret))
    assert load_settings().password == PASSWORD


def test_config_generates_session_secret_once(env, tmp_path):
    env(SESSION_SECRET=None)
    first = load_settings()
    assert first.generated_secret and (tmp_path / "session.key").exists()
    assert oct((tmp_path / "session.key").stat().st_mode & 0o777) == "0o600"
    second = load_settings()
    assert second.session_secret == first.session_secret and not second.generated_secret


# ------------------------------------------------------------------ auth


def test_login_page_shows_client_ip_and_headers(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app, peer="10.0.0.2") as c:
            r = await c.get("/login", headers=PROXY_HEADERS)
            assert r.status_code == 200
            assert "203.0.113.42" in r.text
            assert r.headers["content-security-policy"].startswith("default-src 'none'")
            assert r.headers["x-frame-options"] == "DENY"
            assert r.headers["cache-control"] == "no-store"
            assert "server" not in r.headers
            r = await c.get("/")
            assert r.status_code == 303 and r.headers["location"] == "/login"

    run(go())


def test_login_wrong_password_then_lockout(make_client):
    app, _, _ = make_client(LOGIN_MAX_FAILURES="2", LOGIN_LOCK_SECONDS="30")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            r = await login(c, "nope")
            assert r.status_code == 401 and "wl_session" not in r.cookies
            r = await login(c, "nope")
            assert r.status_code == 401 and "30" in r.text
            r = await login(c, PASSWORD)  # locked even with the right password
            assert r.status_code == 429
            # another client is unaffected
            async with await _client(app, peer="192.0.2.9") as other:
                r = await login(other, PASSWORD, headers={"x-forwarded-for": "198.51.100.7"})
                assert r.status_code == 303

    run(go())


def test_login_sets_hardened_cookie_and_logout_clears_it(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            # the way a browser posts it: with Origin and Sec-Fetch-Site
            r = await login(c, headers={"origin": "http://whitelist.test", "sec-fetch-site": "same-origin"})
            assert r.status_code == 303 and r.headers["location"] == "/"
            assert r.headers["referrer-policy"] == "same-origin"
            cookie = r.headers["set-cookie"]
            assert "HttpOnly" in cookie and "SameSite=strict" in cookie.replace("Strict", "strict") and "Path=/" in cookie
            r = await c.get("/")
            assert r.status_code == 200
            token = csrf_of(r.text)
            r = await c.post("/logout", data={"_csrf": token})
            assert r.status_code == 303
            r = await c.get("/")
            assert r.status_code == 303
            # the old cookie is dead server-side, not just deleted in the browser
            c.cookies.set("wl_session", cookie.split(";", 1)[0].split("=", 1)[1])
            r = await c.get("/")
            assert r.status_code == 303

    run(go())


def test_cross_site_login_posts_do_not_count_as_failures(make_client):
    app, _, _ = make_client(LOGIN_MAX_FAILURES="2")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            for _ in range(5):
                r = await login(c, "nope", headers={"sec-fetch-site": "cross-site"})
                assert r.status_code == 403
            r = await login(c, PASSWORD)
            assert r.status_code == 303

    run(go())


def test_ipv6_rotation_shares_one_throttle_key(make_client):
    app, _, _ = make_client(LOGIN_MAX_FAILURES="2")

    async def go():
        async with app.router.lifespan_context(app), await _client(app, peer="10.0.0.2") as c:
            await login(c, "nope", headers={"x-forwarded-for": "2001:db8:1:2::1"})
            await login(c, "nope", headers={"x-forwarded-for": "2001:db8:1:2::2"})
            r = await login(c, PASSWORD, headers={"x-forwarded-for": "2001:db8:1:2:ffff::9"})
            assert r.status_code == 429
            r = await login(c, PASSWORD, headers={"x-forwarded-for": "2001:db8:1:3::1"})
            assert r.status_code == 303

    run(go())


def test_unresolvable_client_cannot_log_in(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app, peer="10.0.0.2") as c:
            r = await login(c, PASSWORD, headers={"x-forwarded-for": "203.0.113.5, garbage"})
            assert r.status_code == 403

    run(go())


def test_chunked_posts_are_refused(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            r = await c.post("/login", content=b"password=x", headers={"transfer-encoding": "chunked"})
            assert r.status_code == 411

    run(go())


def test_secure_cookie_uses_host_prefix(make_client):
    app, _, _ = make_client(COOKIE_SECURE="yes", HSTS="yes")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            r = await login(c)
            assert r.headers["set-cookie"].startswith("__Host-wl_session=")
            assert "Secure" in r.headers["set-cookie"]
            assert r.headers["strict-transport-security"].startswith("max-age=")

    run(go())


# ------------------------------------------------------------------ entries


def test_add_extend_delete_flow_triggers_bunkerweb(make_client, fake_bw):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app, peer="10.0.0.2") as c:
            await login(c, headers=PROXY_HEADERS)
            page = await c.get("/", headers=PROXY_HEADERS)
            assert "not on the whitelist yet" in page.text
            token = csrf_of(page.text)

            r = await c.post(
                "/entries",
                data={"network": "203.0.113.42", "label": "Jake", "duration": "7", "_csrf": token},
                headers=PROXY_HEADERS,
            )
            assert r.status_code == 303
            page = await c.get("/", headers=PROXY_HEADERS)
            assert "203.0.113.42 is allowed until" in page.text
            assert "on the whitelist until" in page.text
            entry = store.find("203.0.113.42")
            assert entry and entry.label == "Jake" and entry.created_by == "203.0.113.42"
            assert abs((entry.expires_at - datetime.now(UTC)) - timedelta(days=7)) < timedelta(minutes=1)
            assert (
                "DELETE",
                "/cache/global/whitelist/whitelist-download/" + cache_file_name("http://whitelister:8080/ips.txt"),
            ) in fake_bw.calls

            # extend by 14 days from the current end
            r = await c.post(f"/entries/{entry.id}/extend", data={"duration": "14", "_csrf": token})
            assert r.status_code == 303
            updated = store.get(entry.id)
            assert abs((updated.expires_at - entry.expires_at) - timedelta(days=14)) < timedelta(seconds=1)

            # forever
            r = await c.post(f"/entries/{entry.id}/extend", data={"duration": "forever", "_csrf": token})
            assert store.get(entry.id).expires_at is None
            page = await c.get("/")
            assert "∞ forever" in page.text

            # until a date
            r = await c.post(f"/entries/{entry.id}/extend", data={"duration": "date", "until": "2030-01-01", "_csrf": token})
            assert store.get(entry.id).expires_at == datetime(2030, 1, 2, tzinfo=UTC)

            # the list BunkerWeb fetches
            r = await c.get("/ips.txt")
            assert r.status_code == 200 and r.text == "# bunkerweb-whitelister\n203.0.113.42\n"

            r = await c.post(f"/entries/{entry.id}/delete", data={"_csrf": token})
            assert r.status_code == 303 and store.get(entry.id) is None
            r = await c.get("/ips.txt")
            assert r.text == "# bunkerweb-whitelister\n"

    run(go())


def test_add_validation_errors_are_shown(make_client):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            for data, text in [
                ({"network": "nope", "duration": "7"}, "not a valid IP"),
                ({"network": "0.0.0.0/0", "duration": "7"}, "/16 or smaller"),
                ({"network": "1.2.3.4", "duration": ""}, "Pick how long"),
                ({"network": "1.2.3.4", "duration": "date", "until": "2001-01-01"}, "must be in the future"),
                ({"network": "1.2.3.4", "duration": "7", "label": "x" * 70}, "limited to 64"),
            ]:
                r = await c.post("/entries", data={**data, "_csrf": token})
                assert r.status_code == 303
                page = await c.get("/")
                assert text in page.text, text
            assert store.count() == 0

    run(go())


def test_csrf_and_cross_site_posts_are_rejected(make_client):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            r = await c.post("/entries", data={"network": "1.2.3.4", "duration": "7", "_csrf": "0" * 64})
            assert r.status_code == 303 and store.count() == 0
            r = await c.post(
                "/entries",
                data={"network": "1.2.3.4", "duration": "7", "_csrf": token},
                headers={"sec-fetch-site": "cross-site"},
            )
            assert store.count() == 0
            r = await c.post(
                "/entries",
                data={"network": "1.2.3.4", "duration": "7", "_csrf": token},
                headers={"origin": "https://evil.example"},
            )
            assert store.count() == 0
            # without a session at all
            async with await _client(app) as anon:
                r = await anon.post("/entries", data={"network": "1.2.3.4", "duration": "7", "_csrf": token})
                assert r.status_code == 303 and r.headers["location"] == "/login"
            assert store.count() == 0

    run(go())


def test_sync_failure_is_reported_and_retried(make_client, fake_bw):
    app, store, _ = make_client()
    fake_bw.fail = True

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            await c.post("/entries", data={"network": "1.2.3.4", "duration": "7", "_csrf": token})
            page = await c.get("/")
            assert "could not be told to refresh" in page.text
            assert 'data-state="error"' in page.text
            assert store.count() == 1  # saved locally regardless
            fake_bw.fail = False
            await app.state.client.trigger_refresh()
            page = await c.get("/")
            assert 'data-state="ok"' in page.text

    run(go())


def test_first_run_without_cache_schedules_the_job(make_client, fake_bw):
    app, _, _ = make_client()
    fake_bw.cache_exists = False

    async def go():
        async with app.router.lifespan_context(app):
            await app.state.client.trigger_refresh()
        assert ("POST", "/jobs/run") in fake_bw.calls

    run(go())


# ------------------------------------------------------------------ the plain list


def test_ips_txt_only_for_direct_requests_from_allowed_networks(make_client):
    app, _, _ = make_client(LIST_ALLOWED_NETWORKS="10.0.0.0/8")

    async def go():
        async with app.router.lifespan_context(app):
            async with await _client(app, peer="10.0.0.3") as c:
                assert (await c.get("/ips.txt")).status_code == 200
                # came through a proxy -> never, even from an allowed peer
                assert (await c.get("/ips.txt", headers={"x-forwarded-for": "10.0.0.4"})).status_code == 403
                assert (await c.get("/ips.txt", headers={"forwarded": "for=10.0.0.4"})).status_code == 403
            async with await _client(app, peer="203.0.113.9") as outsider:
                assert (await outsider.get("/ips.txt")).status_code == 403

    run(go())


def test_ips_txt_token(make_client):
    app, _, _ = make_client(LIST_TOKEN="s3cret-token")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            assert (await c.get("/ips.txt")).status_code == 403
            assert (await c.get("/ips.txt?token=wrong")).status_code == 403
            assert (await c.get("/ips.txt?token=s3cret-token")).status_code == 200

    run(go())


def test_expired_entries_leave_the_list_and_purge(make_client):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            now = datetime.now(UTC)
            store.upsert("198.51.100.7", "old", now - timedelta(seconds=1), now, "")
            store.upsert("198.51.100.8", "new", now + timedelta(days=1), now, "")
            r = await c.get("/ips.txt")
            assert r.text == "# bunkerweb-whitelister\n198.51.100.8\n"
            await login(c)
            page = await c.get("/")
            assert "expired on" in page.text
            assert store.purge_expired(datetime.now(UTC))[0].network == "198.51.100.7"

    run(go())


def test_german_translation(make_client):
    app, _, _ = make_client(WHITELISTER_LANG="de")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            r = await c.get("/login")
            assert "Du kommst gerade von" in r.text and 'lang="de"' in r.text

    run(go())


def test_oversized_bodies_are_rejected(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            r = await c.post("/login", content=b"password=" + b"a" * 20000, headers={"content-type": "application/x-www-form-urlencoded"})
            assert r.status_code == 413

    run(go())


def test_healthz_and_hidden_docs(make_client):
    app, _, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            health = (await c.get("/healthz")).json()
            assert health == {"status": "ok"}
            assert (await c.get("/docs")).status_code == 404
            assert (await c.get("/openapi.json")).status_code == 404

    run(go())


# ------------------------------------------------------------------ audit regressions


def test_extend_reapplies_current_policy(env, fake_bw, tmp_path):
    from whitelister.app import create_app
    from whitelister.bunkerweb import BunkerWebClient
    from whitelister.entries import EntryStore

    def build(**overrides):
        env(**overrides)
        settings = load_settings()
        store = EntryStore(tmp_path / "db.sqlite3")  # file-backed: the second app reopens the same rows
        bw = BunkerWebClient(settings)
        bw._client = httpx.AsyncClient(transport=httpx.MockTransport(fake_bw.handler), base_url=settings.bw_api_url or "http://x")
        return create_app(settings, store=store, client=bw), store

    app, store = build(ALLOW_PRIVATE="yes", MIN_PREFIX_V4="8")

    async def seed():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            await c.post("/entries", data={"network": "10.0.0.0/8", "duration": "7", "_csrf": token})
            return store.find("10.0.0.0/8")

    entry = run(seed())
    assert entry is not None

    app2, store2 = build(ALLOW_PRIVATE="no", MIN_PREFIX_V4="16")  # same rows, tightened policy

    async def go():
        async with app2.router.lifespan_context(app2), await _client(app2) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            for data in ({"duration": "14"}, {"duration": "forever"}):
                r = await c.post(f"/entries/{entry.id}/extend", data={**data, "_csrf": token})
                assert r.status_code == 303
                assert "/16 or smaller" in (await c.get("/")).text
                assert store2.get(entry.id).expires_at == entry.expires_at

    run(go())


def test_scope_id_cannot_smuggle_lines_into_the_list(make_client):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            token = csrf_of((await c.get("/")).text)
            r = await c.post("/entries", data={"network": "2a00::1%x\n127.0.0.1", "duration": "7", "_csrf": token})
            assert r.status_code == 303 and store.count() == 0
            # a legacy row written before the parser fix never contributes more than one line
            store.upsert("2a00::1%x\n127.0.0.1", "legacy", None, datetime.now(UTC), "")
            store.upsert("203.0.113.5", "ok", None, datetime.now(UTC), "")
            assert (await c.get("/ips.txt")).text == "# bunkerweb-whitelister\n203.0.113.5\n"

    run(go())


def test_syncer_survives_a_store_error_and_healthz_reflects_liveness(make_client):
    app, store, _ = make_client()

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            syncer = app.state.syncer
            calls = {"n": 0}
            original = store.expired_between

            def boom(*a, **k):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise RuntimeError("database is locked")
                return original(*a, **k)

            store.expired_between = boom
            syncer.request_refresh()
            await asyncio.sleep(0.2)
            assert syncer.alive()
            assert (await c.get("/healthz")).status_code == 200
            syncer.request_refresh()
            await asyncio.sleep(0.2)
            assert calls["n"] >= 2 and syncer.alive()
            # a dead loop is visible to the container healthcheck
            await syncer.stop()
            assert (await c.get("/healthz")).status_code == 503

    run(go())


def test_persistent_cache_miss_is_reported_as_error(make_client, fake_bw):
    app, _, _ = make_client()
    fake_bw.cache_exists = False

    async def go():
        async with app.router.lifespan_context(app):
            client = app.state.client
            await client.trigger_refresh()  # first miss: the job is scheduled, counts as success
            assert client.status.ok
            with pytest.raises(RuntimeError, match="WHITELIST_URL"):
                await client.trigger_refresh()  # still missing after a job ran: a name mismatch
            assert "WHITELIST_URL" in (client.status.last_error or "")
            fake_bw.cache_exists = True
            await client.trigger_refresh()
            assert client.status.ok and client.status.misses == 0

    run(go())


def test_footer_never_shows_the_list_token(make_client):
    app, _, _ = make_client(LIST_TOKEN="s3cret-token", WHITELIST_URL="http://whitelister:8080/ips.txt?token=s3cret-token")

    async def go():
        async with app.router.lifespan_context(app), await _client(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "s3cret-token" not in page and "http://whitelister:8080/ips.txt" in page

    run(go())


def test_placeholder_secrets_are_refused(env):
    env(WHITELISTER_PASSWORD="change-me-to-at-least-12-characters")
    with pytest.raises(ConfigError):
        load_settings()
    env(LIST_TOKEN="change-me-list-token")
    with pytest.raises(ConfigError):
        load_settings()
    env(LIST_TOKEN_FILE=None)


def test_empty_list_token_file_means_no_token(env, tmp_path):
    empty = tmp_path / "empty"
    empty.write_text("\n")
    env(LIST_TOKEN_FILE=str(empty))
    assert load_settings().list_token is None


# --- BunkerWeb API authentication (issue: non-admin ACL users got HTTP 401) -------------------


def test_acl_user_exchanges_credentials_for_a_biscuit_token_once(make_client, fake_bw):
    """Non-admin users cannot use Basic on protected routes: the client must obtain a token."""
    fake_bw.require_token = True
    app, _store, settings = make_client()
    client = app.state.client

    async def run():
        await client.trigger_refresh()
        await client.trigger_refresh()

    asyncio.run(run())
    assert client.status.ok
    cache_path = "/cache/global/whitelist/whitelist-download/" + cache_file_name(settings.whitelist_url)
    assert [p for _, p in fake_bw.calls] == ["/auth", cache_path, cache_path]
    assert fake_bw.auth_headers[1:] == ["Bearer biscuit-1", "Bearer biscuit-1"]


def test_expired_token_is_renewed_once_and_the_call_retried(make_client, fake_bw):
    fake_bw.require_token = True
    app, _store, settings = make_client()
    client = app.state.client
    asyncio.run(client.trigger_refresh())
    fake_bw.expire_tokens()
    asyncio.run(client.trigger_refresh())
    assert client.status.ok
    assert fake_bw.issued == ["biscuit-1", "biscuit-2"]
    # the refused call, the re-auth, then the retry with the new token
    assert [p for _, p in fake_bw.calls][-3:] == [
        "/cache/global/whitelist/whitelist-download/" + cache_file_name(settings.whitelist_url),
        "/auth",
        "/cache/global/whitelist/whitelist-download/" + cache_file_name(settings.whitelist_url),
    ]
    assert fake_bw.auth_headers[-1] == "Bearer biscuit-2"


def test_wrong_api_credentials_are_reported_without_retry_storm(make_client, fake_bw):
    fake_bw.require_token = True
    app, _store, _settings = make_client(BW_API_PASSWORD="not-the-password")
    client = app.state.client
    with pytest.raises(RuntimeError, match="authentication rejected"):
        asyncio.run(client.trigger_refresh())
    assert client.status.last_error.startswith("authentication rejected")
    assert [p for _, p in fake_bw.calls] == ["/auth"]


def test_token_refused_twice_is_an_error_not_a_loop(make_client, fake_bw):
    fake_bw.require_token = True
    app, _store, _settings = make_client()
    client = app.state.client
    fake_bw.valid_tokens = set()  # the API never accepts what it issues (e.g. CHECK_PRIVATE_IP mismatch)
    original = fake_bw.handler

    def handler(request):
        resp = original(request)
        fake_bw.valid_tokens.clear()
        return resp

    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://bw-api:8888")
    with pytest.raises(RuntimeError, match="HTTP 401"):
        asyncio.run(client.trigger_refresh())
    assert [p for _, p in fake_bw.calls].count("/auth") == 2


def test_static_admin_token_skips_the_auth_endpoint(make_client, fake_bw):
    fake_bw.require_token = True
    fake_bw.valid_tokens.add("break-glass")
    app, _store, _settings = make_client(BW_API_TOKEN="break-glass", BW_API_USERNAME=None, BW_API_PASSWORD=None)
    client = app.state.client
    asyncio.run(client.trigger_refresh())
    assert client.status.ok
    assert "/auth" not in [p for _, p in fake_bw.calls]
    assert fake_bw.auth_headers == ["Bearer break-glass"]


def test_forbidden_names_the_missing_permissions(make_client, fake_bw):
    app, _store, _settings = make_client(BW_API_TOKEN="read-only-token", BW_API_USERNAME=None, BW_API_PASSWORD=None)
    client = app.state.client
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(403)), base_url="http://bw-api:8888")
    with pytest.raises(RuntimeError, match="cache_read, cache_delete or job_run"):
        asyncio.run(client.trigger_refresh())


# --- Installable app (manifest, service worker, offline page) ---------------------------------


def test_manifest_icons_and_service_worker_are_served(make_client):
    app, _store, _settings = make_client()
    from whitelister import __version__

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            manifest = await c.get("/static/manifest.webmanifest")
            assert manifest.status_code == 200
            data = manifest.json()
            assert data["start_url"] == "/" and data["scope"] == "/" and data["display"] == "standalone"
            for icon in data["icons"]:
                r = await c.get(icon["src"])
                assert r.status_code == 200, icon["src"]
                assert r.headers["content-type"].startswith(icon["type"])
            sw = await c.get("/sw.js")
            assert sw.status_code == 200
            assert sw.headers["content-type"].startswith("text/javascript")
            assert sw.headers["cache-control"] == "no-store"  # the browser always re-checks the worker
            assert f"'{__version__}'" in sw.text and "__VERSION__" not in sw.text
            # everything the worker precaches exists, and nothing sensitive is on that list
            precache = re.findall(r"^\s+'(/[^']+)',$", sw.text, re.M)
            assert precache and all(p == "/offline" or p.startswith("/static/") for p in precache)
            for path in precache:
                r = await c.get(path)
                assert r.status_code == 200, path
            page = await c.get("/")
            csp = page.headers["content-security-policy"]
            for directive in ("manifest-src 'self'", "worker-src 'self'", "connect-src 'self'"):
                assert directive in csp
            assert 'rel="manifest"' in (await c.get("/login")).text

    asyncio.run(run())


def test_offline_page_needs_no_login_and_holds_no_data(make_client):
    app, store, _settings = make_client()
    now = datetime.now(UTC)
    store.upsert("198.51.100.7", "secret label", now + timedelta(days=1), now, "203.0.113.1")

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            r = await c.get("/offline")
            assert r.status_code == 200
            assert "198.51.100.7" not in r.text and "secret label" not in r.text
            assert r.headers["cache-control"] == "no-store"

    asyncio.run(run())


# --- quality of life: quick extend, prefill links, history, fetch confirmation, backup -------


async def _proxied(app):
    transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 40000))  # a trusted proxy forwarding 203.0.113.9
    return httpx.AsyncClient(transport=transport, base_url="http://t", headers={"X-Forwarded-For": "203.0.113.9"})


def _csrf(page: str) -> str:
    return re.search(r'name="_csrf" value="([^"]+)"', page).group(1)


def test_quick_extend_button_extends_own_listed_address(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "quick-extend" not in page  # nothing listed yet: no quick button
            await c.post("/entries", data={"network": "203.0.113.9", "label": "me", "duration": "7", "_csrf": _csrf(page)})
            page = (await c.get("/")).text
            m = re.search(r'action="/entries/(\d+)/extend" class="quick-extend".*?name="duration" value="(\d+)"', page, re.S)
            assert m, "quick extend form missing"
            before = store.get(int(m.group(1))).expires_at
            r = await c.post(f"/entries/{m.group(1)}/extend", data={"duration": m.group(2), "_csrf": _csrf(page)})
            assert r.status_code == 303
            after = store.get(int(m.group(1))).expires_at
            assert after - before == timedelta(days=int(m.group(2)))

    asyncio.run(run())


def test_prefill_link_survives_login_and_only_prefills(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            r = await c.get("/?add=me&days=7&label=Laptop")
            assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
            login_page = (await c.get(r.headers["location"])).text
            assert 'name="next" value="/?add=me&amp;days=7&amp;label=Laptop"' in login_page
            r = await c.post("/login", data={"password": PASSWORD, "next": "/?add=me&days=7&label=Laptop"})
            assert r.headers["location"] == "/?add=me&days=7&label=Laptop"
            page = (await c.get(r.headers["location"])).text
            assert 'value="203.0.113.9"' in page and 'id="dur-7" value="7" checked' in page and 'value="Laptop"' in page
            assert store.count() == 0  # a link never writes anything
            # an outside destination is never followed
            r = await c.post("/login", data={"password": PASSWORD, "next": "https://evil.example/"})
            assert r.headers["location"] == "/"
            r = await c.post("/login", data={"password": PASSWORD, "next": "//evil.example/x"})
            assert r.headers["location"] == "/"
            # a network in the link that violates the policy falls back to the visitor's address
            page = (await c.get("/?add=10.0.0.0/8")).text
            assert 'value="203.0.113.9"' in page

    asyncio.run(run())


def test_history_shows_the_last_five_actions(make_client, fake_bw):
    app, _store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "history" not in page
            for i in range(7):
                await c.post("/entries", data={"network": f"198.51.100.{i}", "label": f"h{i}", "duration": "7", "_csrf": _csrf(page)})
            page = (await c.get("/")).text
            rows = re.findall(r"<li><span class=\"mono micro\">[^<]+</span> <span>([^<]+)</span></li>", page)
            assert len(rows) == 5
            assert rows[0].startswith("198.51.100.6") and "h6" in rows[0]
            assert "198.51.100.0" not in "".join(rows)

    asyncio.run(run())


def test_entries_show_whether_bunkerweb_picked_them_up(make_client, fake_bw):
    app, _store, _settings = make_client(LIST_ALLOWED_NETWORKS="127.0.0.0/8", LIST_TOKEN=None)

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            csrf = _csrf(page)
            await c.post("/entries", data={"network": "198.51.100.1", "duration": "7", "_csrf": csrf})
            page = (await c.get("/")).text
            assert "has not fetched the list yet" in page
            assert 'data-ok="no"' in page and 'data-ok="yes"' not in page
        # BunkerWeb fetches the list (a direct request without forwarding headers)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 5000)), base_url="http://t") as bw:
            assert (await bw.get("/ips.txt")).status_code == 200
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "last fetched the list at" in page
            assert 'data-ok="yes"' in page and 'data-ok="no"' not in page
            # a later change is unconfirmed again until the next fetch
            await c.post("/entries", data={"network": "198.51.100.2", "duration": "7", "_csrf": _csrf(page)})
            page = (await c.get("/")).text
            assert 'data-ok="no"' in page and 'data-ok="yes"' in page

    asyncio.run(run())


def test_export_and_import_round_trip(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            assert (await c.get("/export")).status_code == 303  # login required
            await login(c)
            page = (await c.get("/")).text
            csrf = _csrf(page)
            await c.post("/entries", data={"network": "198.51.100.1", "label": "one", "duration": "7", "_csrf": csrf})
            await c.post("/entries", data={"network": "198.51.100.0/24", "label": "net", "duration": "forever", "_csrf": csrf})
            r = await c.get("/export")
            assert r.status_code == 200 and r.headers["content-disposition"].startswith("attachment;")
            data = r.json()
            assert data["format"] == "bunkerweb-whitelister/1" and len(data["entries"]) == 2
            # wipe and restore, with one entry that is already over
            for e in store.list():
                store.delete(e.id)
            data["entries"].append({"network": "198.51.100.9", "label": "old", "expires_at": "2020-01-01T00:00:00+00:00"})
            files = {"file": ("whitelist.json", json.dumps(data).encode(), "application/json")}
            r = await c.post("/import", data={"_csrf": csrf}, files=files)
            assert r.status_code == 303
            page = (await c.get("/")).text
            assert "2 entries imported, 1 already over and skipped." in page
            assert {e.network: e.label for e in store.list()} == {"198.51.100.1": "one", "198.51.100.0/24": "net"}
            assert store.get(store.find("198.51.100.0/24").id).expires_at is None
            # garbage, policy violations and oversize are refused without touching the list
            r = await c.post("/import", data={"_csrf": csrf}, files={"file": ("x.json", b"not json", "application/json")})
            assert "not a whitelist export" in (await c.get("/")).text
            bad = json.dumps({"entries": [{"network": "10.0.0.0/8", "label": "private"}]}).encode()
            await c.post("/import", data={"_csrf": csrf}, files={"file": ("x.json", bad, "application/json")})
            assert "Import stopped at 10.0.0.0/8" in (await c.get("/")).text
            big = b"[" + b" " * (300 * 1024) + b"]"
            r = await c.post("/import", data={"_csrf": csrf}, files={"file": ("x.json", big, "application/json")})
            assert r.status_code == 413
            assert store.count() == 2
            # no CSRF token: refused
            r = await c.post("/import", files={"file": ("x.json", json.dumps(data).encode(), "application/json")})
            assert "expired" in (await c.get("/")).text or store.count() == 2

    asyncio.run(run())


# --- invitations: a link that lets someone put their own address on the list -----------------


def _guest(app, ip: str):
    """A visitor who is not logged in, arriving through the trusted proxy from ``ip``."""
    transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 40000))
    return httpx.AsyncClient(transport=transport, base_url="http://wl.example", headers={"X-Forwarded-For": ip, "Host": "wl.example"})


async def _make_invite(c, csrf, **form):
    data = {"name": "Tax advisor", "access_days": "14", "link_days": "14", "max_addresses": "3", "_csrf": csrf, **form}
    r = await c.post("/invites", data=data)
    assert r.status_code == 303, r.text
    page = (await c.get("/")).text
    m = re.search(r'data-copy-source aria-label="[^"]*" value="([^"]+)"|value="(https?://[^"]+/i/[^"]+)"', page)
    assert m, "link not shown"
    url = m.group(1) or m.group(2)
    return url, page


def test_invite_is_created_once_shown_and_redeemed_by_a_guest(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, page = await _make_invite(c, csrf)
            assert url.startswith("http://wl.example/i/") or url.startswith("http://t/i/")
            token = url.rsplit("/", 1)[1]
            assert len(token) >= 30
            assert "Copy it now" in page
            assert token not in json.dumps([dict(r) for r in store._conn.execute("SELECT * FROM invites")])  # only the hash is stored
            page = (await c.get("/")).text
            assert "Copy it now" not in page  # shown exactly once
            assert "0 of 3 addresses used" in page
        # the guest opens the link: a GET changes nothing (mail scanners fetch links)
        async with _guest(app, "198.51.100.77") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "Unlock my access" in r.text and "3 more addresses" in r.text
            assert store.count() == 0
            r = await g.post(f"/i/{token}", headers={"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"})
            assert r.status_code == 200 and "valid until" in r.text and "2 more addresses" in r.text
            entry = store.find("198.51.100.77")
            assert entry is not None and entry.label == "Tax advisor" and entry.created_by == "invite:Tax advisor"
            assert timedelta(days=13, hours=23) < entry.expires_at - datetime.now(UTC) <= timedelta(days=14)
            assert ("DELETE", "/cache/global/whitelist/whitelist-download/" + cache_file_name(_settings.whitelist_url)) in fake_bw.calls
            # a second click from the same address refreshes, but does not consume the budget
            store.set_expiry(entry.id, datetime.now(UTC) + timedelta(days=1))
            r = await g.get(f"/i/{token}")
            assert "already unlocked" in r.text and "Renew my access" in r.text
            r = await g.post(f"/i/{token}", headers={"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"})
            assert "2 more addresses" in r.text
            assert store.find("198.51.100.77").expires_at - datetime.now(UTC) > timedelta(days=13)
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "1 of 3 addresses used" in page and "198.51.100.77" in page
            assert "198.51.100.77 unlocked via link · Tax advisor" in page
            assert "198.51.100.77 renewed via link · Tax advisor" in page

    asyncio.run(run())


def test_invite_budget_counts_addresses_with_ipv6_per_64(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf, max_addresses="2")
            token = url.rsplit("/", 1)[1]
        hdr = {"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"}
        async with _guest(app, "2001:db8:1:2:aaaa::1") as g:
            assert (await g.post(f"/i/{token}", headers=hdr)).status_code == 200
        async with _guest(app, "2001:db8:1:2:bbbb::9") as g:  # same /64: the same address for the budget
            r = await g.post(f"/i/{token}", headers=hdr)
            assert r.status_code == 200 and "1 more address" in r.text
        assert store.find("2001:db8:1:2::/64") is not None
        async with _guest(app, "198.51.100.1") as g:
            r = await g.post(f"/i/{token}", headers=hdr)
            assert r.status_code == 200 and "0 more addresses" in r.text
        async with _guest(app, "198.51.100.2") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "used up its addresses" in r.text
            r = await g.post(f"/i/{token}", headers=hdr)
            assert r.status_code == 409 and store.find("198.51.100.2") is None
        async with _guest(app, "198.51.100.1") as g:  # a known address still works after exhaustion
            assert "valid until" in (await g.post(f"/i/{token}", headers=hdr)).text

    asyncio.run(run())


def test_invite_closed_links_and_guessing(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf)
            token = url.rsplit("/", 1)[1]
            # revoke
            page = (await c.get("/")).text
            invite_id = re.search(r'action="/invites/(\d+)/revoke"', page).group(1)
            await c.post(f"/invites/{invite_id}/revoke", data={"_csrf": csrf})
            assert "Link revoked · Tax advisor" in (await c.get("/")).text
        hdr = {"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"}
        async with _guest(app, "198.51.100.5") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 404 and "no longer valid" in r.text
            assert (await g.post(f"/i/{token}", headers=hdr)).status_code == 404
            assert store.count() == 0
            # unknown tokens are throttled like wrong passwords
            codes = []
            for i in range(12):
                codes.append((await g.get(f"/i/{'x' * 32}{i:02d}")).status_code)
            assert 429 in codes
        # an expired link
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf, link_days="7")
            token2 = url.rsplit("/", 1)[1]
        store._conn.execute("UPDATE invites SET valid_until = '2020-01-01T00:00:00'")
        async with _guest(app, "198.51.100.6") as g:
            assert (await g.post(f"/i/{token2}", headers=hdr)).status_code == 404
        # creating needs a session and a CSRF token
        async with _guest(app, "198.51.100.7") as g:
            r = await g.post("/invites", data={"name": "x", "access_days": "14", "link_days": "14", "max_addresses": "3"})
            assert r.status_code == 303 and r.headers["location"] == "/login"

    asyncio.run(run())


def test_invite_page_carries_its_own_styles(make_client, fake_bw):
    """Guests usually cannot reach /static/ (login proxy, whitelist): the page must look right on its own."""
    app, _store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.9") as g:
            for path in (f"/i/{token}", "/i/" + "x" * 32):
                r = await g.get(path)
                assert "/static/app.css" not in r.text and "/static/app.js" not in r.text
                nonce = re.search(r"style-src 'self' 'nonce-([^']+)'", r.headers["content-security-policy"]).group(1)
                assert f'<style nonce="{nonce}">' in r.text and "--mono:" in r.text
                assert "url(/static/fonts/" in r.text and 'class="skinswitch"' not in r.text

    asyncio.run(run())


def test_invite_page_has_a_messenger_preview(make_client, fake_bw):
    app, _store, _settings = make_client(PUBLIC_URL="https://wl.example")

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.9") as g:
            r = await g.get(f"/i/{token}")
            assert '<meta property="og:title" content="Access invitation: Tax advisor">' in r.text
            assert '<meta property="og:image" content="https://wl.example/i/og.png">' in r.text
            assert f'<meta property="og:url" content="https://wl.example/i/{token}">' in r.text
            assert "<title>Access invitation: Tax advisor</title>" in r.text
            img = await g.get("/i/og.png")
            assert img.status_code == 200 and img.headers["content-type"] == "image/png" and img.content[:4] == b"\x89PNG"
            assert img.headers["cache-control"] == "public, max-age=86400"
            # a dead link reveals no name
            r = await g.get("/i/" + "x" * 32)
            assert "og:title" in r.text and "Tax advisor" not in r.text

    asyncio.run(run())


QR_ASIDE = '<aside class="invite-qr">'


def _qr_modules(page: str) -> tuple[int, set[tuple[int, int]]]:
    """The dark modules the page draws, read back from the SVG path."""
    svg = re.search(r'<svg class="qr" viewBox="0 0 (\d+) \1".*?<path d="([^"]+)" fill="#000"/>', page, re.S)
    assert svg, "no QR code on the page"
    dark = set()
    for x, y, w in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\d+z", svg.group(2)):
        dark.update((int(x) + i, int(y)) for i in range(int(w)))
    return int(svg.group(1)), dark


def test_invite_page_offers_the_link_as_a_qr_code(make_client, fake_bw):
    import segno

    hdr = {"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"}
    app, _store, _settings = make_client(PUBLIC_URL="https://wl.example")

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), max_addresses="2")
            token = url.rsplit("/", 1)[1]
            assert QR_ASIDE not in (await c.get("/")).text  # the operator page shows the link, not a code
        async with _guest(app, "198.51.100.9") as g:
            r = await g.get(f"/i/{token}")
            assert "On your phone too?" in r.text
            # The code holds exactly the public link, with the quiet zone scanners need around it.
            size, dark = _qr_modules(r.text)
            matrix = segno.make(f"https://wl.example/i/{token}", error="m", micro=False).matrix
            assert size == len(matrix) + 8
            assert dark == {(x + 4, y + 4) for y, row in enumerate(matrix) for x, on in enumerate(row) if on}
            # Drawn inside the page: no image request, no inline style, nothing the CSP would have to allow.
            assert "<img" not in r.text and " style=" not in r.text
            # One slot left after this redemption: the code stays for the second device.
            r = await g.post(f"/i/{token}", headers=hdr)
            assert r.status_code == 200 and QR_ASIDE in r.text
        async with _guest(app, "198.51.100.10") as g2:
            # The last slot is gone: a new device could do nothing with the link, so no code is offered.
            r = await g2.post(f"/i/{token}", headers=hdr)
            assert r.status_code == 200 and QR_ASIDE not in r.text
            assert QR_ASIDE not in (await g2.get(f"/i/{token}")).text
        async with _guest(app, "198.51.100.11") as g3:
            r = await g3.get(f"/i/{token}")
            assert QR_ASIDE not in r.text  # exhausted
            assert QR_ASIDE not in (await g3.get("/i/" + "x" * 43)).text  # unknown link

    asyncio.run(run())


def test_invite_qr_code_can_be_switched_off(make_client, fake_bw):
    app, _store, settings = make_client(INVITE_QR="no")
    assert settings.invite_qr is False

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        async with _guest(app, "198.51.100.9") as g:
            r = await g.get("/i/" + url.rsplit("/", 1)[1])
            assert r.status_code == 200 and QR_ASIDE not in r.text and "<svg" not in r.text

    asyncio.run(run())


def test_qr_code_gives_up_quietly_on_text_no_code_can_hold():
    from whitelister.app import qr_code

    assert qr_code("x" * 5000) is None
    assert qr_code("https://wl.example/i/abc")["size"] >= 21 + 8


def test_countdown_defaults_to_thirty_seconds(make_client):
    _app, _store, settings = make_client()
    assert settings.invite_wait_seconds == 30


def test_redeemed_page_shows_a_countdown_unless_disabled(make_client, fake_bw):
    hdr = {"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"}
    for wait, expected in (("45", True), ("0", False)):
        app, _store, _settings = make_client(INVITE_WAIT_SECONDS=wait)

        async def run(app=app, expected=expected):
            async with await _proxied(app) as c:
                await login(c)
                url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
                token = url.rsplit("/", 1)[1]
            async with _guest(app, "198.51.100.9") as g:
                before = (await g.get(f"/i/{token}")).text
                assert 'class="wait"' not in before  # only after the button
                r = await g.post(f"/i/{token}", headers=hdr)
                assert r.status_code == 200
                nonce = re.search(r"style-src 'self' 'nonce-([^']+)'", r.headers["content-security-policy"]).group(1)
                if expected:
                    assert f'<style nonce="{nonce}">.wait{{--wait:45s;--wait-n:45}}</style>' in r.text
                    assert "being unlocked" in r.text and "wait-steps" in r.text and "You can go ahead now." in r.text
                    # The unlock is server-side: the page must not ask the guest to stay on it.
                    assert "do not have to keep this page open" in r.text and "stay on this page" not in r.text
                else:
                    assert 'class="wait"' not in r.text and "It takes a moment" in r.text

        asyncio.run(run())


def test_invite_link_uses_public_url_when_configured(make_client, fake_bw):
    app, _store, _settings = make_client(PUBLIC_URL="https://whitelist.example.org/")

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf)
            assert url.startswith("https://whitelist.example.org/i/")

    asyncio.run(run())


# --- audit run-2 follow-ups: a link only adds, never takes, and cannot be locked by strangers ---

HDR = {"Origin": "http://wl.example", "Sec-Fetch-Site": "same-origin"}


def test_invite_redemption_never_shortens_or_relabels_an_operator_entry(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "198.51.100.77", "label": "Office NAT", "duration": "forever", "_csrf": csrf})
            await c.post("/entries", data={"network": "198.51.100.78", "label": "Branch", "duration": "1", "_csrf": csrf})
            url, _ = await _make_invite(c, csrf)
            token = url.rsplit("/", 1)[1]
        permanent = store.find("198.51.100.77")
        short = store.find("198.51.100.78")
        calls_before = len(fake_bw.calls)
        async with _guest(app, "198.51.100.77") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "Unlock my access" in r.text  # the page does not tell what the operator listed
            r = await g.post(f"/i/{token}", headers=HDR)
            assert r.status_code == 200 and "is permanent" in r.text
            r = await g.get(f"/i/{token}")
            assert "already unlocked permanently" in r.text  # now the link knows the address
        after = store.find("198.51.100.77")
        assert after.expires_at is None and after.label == "Office NAT" and after.created_by == permanent.created_by
        assert len(fake_bw.calls) == calls_before  # nothing changed, so BunkerWeb was not bothered
        async with _guest(app, "198.51.100.78") as g:
            r = await g.post(f"/i/{token}", headers=HDR)
            assert r.status_code == 200
        after = store.find("198.51.100.78")
        assert after.label == "Branch" and after.created_by == short.created_by  # the link only lengthened the period
        assert after.expires_at - datetime.now(UTC) > timedelta(days=13)
        assert len(fake_bw.calls) > calls_before
        async with await _proxied(app) as c:
            await login(c)
            page = (await c.get("/")).text
            assert "2 of 3 addresses used" in page

    asyncio.run(run())


def test_invite_renewal_that_gains_nothing_has_no_side_effects(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf)
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.77") as g:
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            deletes = len(fake_bw.calls)
            events = len(store.events_recent(20))
            for _ in range(5):  # hammering the button right after redeeming changes nothing
                assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            assert len(fake_bw.calls) == deletes and len(store.events_recent(20)) == events
            entry = store.find("198.51.100.77")
            store.set_expiry(entry.id, datetime.now(UTC) + timedelta(days=2))  # now a renewal gains something
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            assert len(fake_bw.calls) > deletes and len(store.events_recent(20)) == events + 1
            assert store.find("198.51.100.77").expires_at - datetime.now(UTC) > timedelta(days=13)

    asyncio.run(run())


def test_removed_invite_address_cannot_readd_itself(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf, max_addresses="1")
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.77") as g:
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
        entry = store.find("198.51.100.77")
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            r = await c.post(f"/entries/{entry.id}/delete", data={"_csrf": csrf})
            assert r.status_code == 303
            page = (await c.get("/")).text
            assert "1 of 1 addresses used" in page and "removed" in page  # the slot stays spent
        async with _guest(app, "198.51.100.77") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "removed from the list" in r.text and "Unlock my access" not in r.text
            r = await g.post(f"/i/{token}", headers=HDR)
            assert r.status_code == 409 and store.find("198.51.100.77") is None
        async with _guest(app, "198.51.100.78") as g:  # and the budget is still exhausted for newcomers
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 409

    asyncio.run(run())


def test_unknown_invite_tokens_from_many_addresses_do_not_lock_real_guests_out(make_client, fake_bw):
    app, _store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf)
            token = url.rsplit("/", 1)[1]
        for i in range(12):  # 36 failures from 12 addresses within a minute
            async with _guest(app, f"203.0.113.{i + 1}") as g:
                for _ in range(3):
                    assert (await g.get(f"/i/{'x' * 32}")).status_code == 404
            async with _guest(app, f"203.0.113.{i + 1}") as g:
                assert (await g.get(f"/i/{'x' * 32}")).status_code == 429  # the guesser itself is locked
        async with _guest(app, "198.51.100.77") as g:  # an untouched holder is not
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "Unlock my access" in r.text
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200

    asyncio.run(run())


def test_prefill_and_invite_name_with_bad_values_do_not_crash(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            r = await c.get("/?add=me&label=" + "a" * 65)
            assert r.status_code == 200 and "Content-Security-Policy" in r.headers and 'value="203.0.113.9"' in r.text
            r = await c.get("/?add=me&days=%C2%B2")  # U+00B2 passes str.isdigit() but not int()
            assert r.status_code == 200 and "Content-Security-Policy" in r.headers
            r = await c.get("/?add=me&days=%D9%A7")  # a non-ASCII decimal digit is not a preset either
            assert r.status_code == 200 and 'id="dur-7" value="7" checked' not in r.text
            csrf = _csrf((await c.get("/")).text)
            form = {"name": "n" * 65, "access_days": "14", "link_days": "14", "max_addresses": "3", "_csrf": csrf}
            r = await c.post("/invites", data=form)
            assert r.status_code == 303 and store.invites_open(datetime.now(UTC)) == []
            assert "64" in (await c.get("/")).text  # the flash names the limit
            assert store.count() == 0

    asyncio.run(run())


def test_exhausted_link_does_not_touch_an_operator_entry_for_a_new_address(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "198.51.100.90", "label": "Visitor", "duration": "1", "_csrf": csrf})
            url, _ = await _make_invite(c, csrf, max_addresses="1")
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.77") as g:
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
        before = store.find("198.51.100.90")
        async with _guest(app, "198.51.100.90") as g:  # on the list thanks to the operator, but new to the spent link
            r = await g.get(f"/i/{token}")
            assert "used up its addresses" in r.text and "already unlocked" not in r.text
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 409
        assert store.find("198.51.100.90").expires_at == before.expires_at
        async with await _proxied(app) as c:
            await login(c)
            assert "1 of 1 addresses used" in (await c.get("/")).text

    asyncio.run(run())


def test_link_handles_expired_purged_and_manually_readded_entries(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url, _ = await _make_invite(c, csrf, max_addresses="1")
            token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.77") as g:
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            entry = store.find("198.51.100.77")
            store.set_expiry(entry.id, datetime.now(UTC) - timedelta(days=1))  # ran out, still in retention
            r = await g.get(f"/i/{token}")
            assert "Unlock my access" in r.text and "already unlocked" not in r.text
            store.purge_expired(datetime.now(UTC))  # and gone altogether
            assert store.find("198.51.100.77") is None
            r = await g.get(f"/i/{token}")
            assert "Unlock my access" in r.text and "permanently" not in r.text
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200  # a natural end may be renewed for free
            assert store.find("198.51.100.77") is not None
        entry = store.find("198.51.100.77")
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            await c.post(f"/entries/{entry.id}/delete", data={"_csrf": csrf})
        async with _guest(app, "198.51.100.77") as g:
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 409  # removed by the operator: refused
        async with await _proxied(app) as c:  # the operator lists the address by hand again
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "198.51.100.77", "label": "Back", "duration": "1", "_csrf": csrf})
        async with _guest(app, "198.51.100.77") as g:
            r = await g.get(f"/i/{token}")
            assert r.status_code == 200 and "Renew my access" in r.text  # listing by hand lifted the block
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200  # the link lengthens the operator's entry
        back = store.find("198.51.100.77")
        assert back.label == "Back" and back.expires_at - datetime.now(UTC) > timedelta(days=13)

    asyncio.run(run())


def test_whoami_reports_the_address_of_this_very_request(make_client, fake_bw):
    app, _store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            r = await c.get("/whoami")
            assert r.status_code == 401 and r.headers["cache-control"] == "no-store"
            await login(c)
            page = (await c.get("/")).text
            assert 'id="client-ip">203.0.113.9<' in page and "Check my address again" in page
            r = await c.get("/whoami")
            assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
            assert r.json()["ip"] == "203.0.113.9" and r.json()["listed"] is False and "not on the whitelist" in r.json()["note"]
            # the next request arrives from another address (VPN switched): nothing is remembered
            r = await c.get("/whoami", headers={"X-Forwarded-For": "198.51.100.5"})
            assert r.json()["ip"] == "198.51.100.5"
            assert 'id="client-ip">198.51.100.5<' in (await c.get("/", headers={"X-Forwarded-For": "198.51.100.5"})).text

    asyncio.run(run())


# --- security audit run-3 (0.4.7) ---------------------------------------------------------------


def test_a_removed_address_stays_removed_for_its_link_when_another_link_adds_it(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            url_a, _ = await _make_invite(c, csrf, name="Link A", access_days="14")
            url_b, _ = await _make_invite(c, _csrf((await c.get("/")).text), name="Link B", access_days="1")
        a, b = url_a.rsplit("/", 1)[1], url_b.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.61") as g:
            assert (await g.post(f"/i/{a}", headers=HDR)).status_code == 200
        entry = store.find("198.51.100.61")
        async with await _proxied(app) as c:
            await login(c)
            await c.post(f"/entries/{entry.id}/delete", data={"_csrf": _csrf((await c.get("/")).text)})
        async with _guest(app, "198.51.100.61") as g:
            assert (await g.post(f"/i/{a}", headers=HDR)).status_code == 409
            assert (await g.post(f"/i/{b}", headers=HDR)).status_code == 200  # another link may add it: one day
            short = store.find("198.51.100.61").expires_at
            # ... but that does not hand link A its reach back
            assert (await g.post(f"/i/{a}", headers=HDR)).status_code == 409
            assert store.find("198.51.100.61").expires_at == short

    asyncio.run(run())


def test_removals_from_before_the_removal_mark_are_backfilled_once(tmp_path):
    import sqlite3

    from whitelister.entries import EntryStore

    path = tmp_path / "old.sqlite3"
    store = EntryStore(path)
    now = datetime.now(UTC)
    inv = store.invite_create("hash" * 16, "Legacy", now + timedelta(days=14), 14, 1, now, "op")
    store.invite_touch_address(inv.id, "198.51.100.50", now)  # removed by the operator, 0.4.2 left no mark
    store.invite_touch_address(inv.id, "198.51.100.51", now)  # simply ran out: stays renewable
    store.event_add("delete", "198.51.100.50", "", "op", now)
    store.event_add("expire", "198.51.100.51", "", "", now)
    for net, by in (("198.51.100.52", "203.0.113.9"), ("198.51.100.53", "invite:Other")):
        store.invite_touch_address(inv.id, net, now)
        store.delete(store.upsert(net, "", None, now, created_by="invite:Legacy").id)
        store.upsert(net, "", None, now, created_by=by)
    store.close()
    raw = sqlite3.connect(path)
    raw.execute("DELETE FROM meta WHERE key = 'removed_backfill'")  # as a database that never ran the backfill
    raw.commit()
    raw.close()

    store = EntryStore(path)
    assert store.invite_address_state(inv.id, "198.51.100.50") == "removed"
    assert store.invite_address_state(inv.id, "198.51.100.51") == "known"
    assert store.invite_address_state(inv.id, "198.51.100.52") == "known"  # listed by hand again before 0.4.7
    assert store.invite_address_state(inv.id, "198.51.100.53") == "removed"  # re-added by another link only
    store.invite_forget_removal("198.51.100.50")
    store.close()
    store = EntryStore(path)  # once only: a block the operator lifted is not put back
    assert store.invite_address_state(inv.id, "198.51.100.50") == "known"


def test_links_leave_room_for_the_operator_and_a_full_list_can_still_be_edited(make_client, fake_bw, monkeypatch):
    import whitelister.entries as entries_mod

    monkeypatch.setattr(entries_mod, "_MAX_ENTRIES", 20)  # reserve: 2 rows
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), max_addresses="0")
        token = url.rsplit("/", 1)[1]
        codes = []
        for i in range(20):
            async with _guest(app, f"198.51.100.{100 + i}") as g:
                codes.append((await g.post(f"/i/{token}", headers=HDR)).status_code)
        assert codes == [200] * 18 + [503] * 2 and store.count() == 18
        async with await _proxied(app) as c:
            await login(c)
            for n in (1, 2):  # the reserve is the operator's
                csrf = _csrf((await c.get("/")).text)
                await c.post("/entries", data={"network": f"192.0.2.{n}", "label": "op", "duration": "7", "_csrf": csrf})
            assert store.count() == 20
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "192.0.2.3", "label": "op", "duration": "7", "_csrf": csrf})
            assert store.find("192.0.2.3") is None  # full
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "192.0.2.1", "label": "renamed", "duration": "forever", "_csrf": csrf})
            assert store.find("192.0.2.1").label == "renamed"  # an entry that exists can still be changed

    asyncio.run(run())


def test_a_link_without_a_fixed_number_still_has_a_ceiling():
    from whitelister.entries import INVITE_UNLIMITED_CEILING, Invite

    now = datetime.now(UTC)
    base = dict(id=1, name="x", created_at=now, created_by="", valid_until=now, access_days=1, max_addresses=0, revoked_at=None)
    assert Invite(**base, used=INVITE_UNLIMITED_CEILING - 1).remaining is None
    assert Invite(**base, used=INVITE_UNLIMITED_CEILING).remaining == 0


def test_a_new_password_ends_the_sessions_of_the_old_one(env, fake_bw, tmp_path):
    from whitelister.app import create_app
    from whitelister.config import load_settings
    from whitelister.entries import EntryStore

    def build(password):
        env(WHITELISTER_PASSWORD=password)
        return create_app(load_settings(), store=EntryStore(tmp_path / "w.sqlite3"))

    async def run():
        app = build(PASSWORD)
        async with await _proxied(app) as c:
            await login(c)
            cookies = dict(c.cookies)
            assert (await c.get("/")).status_code == 200
        app = build(PASSWORD)  # a plain restart keeps the session
        async with await _proxied(app) as c:
            c.cookies.update(cookies)
            assert (await c.get("/")).status_code == 200
        app = build("another-long-password-1")
        async with await _proxied(app) as c:
            c.cookies.update(cookies)
            assert (await c.get("/")).status_code == 303

    asyncio.run(run())


def test_strangers_cannot_lock_a_browser_that_logged_in_before_out(make_client, fake_bw):
    app, _store, _settings = make_client(LOGIN_GLOBAL_BUDGET="30")  # the shared lock is a setting, off by default

    async def run():
        async with await _proxied(app) as c:
            r = await login(c)
            assert r.status_code == 303 and "wl_known" in r.headers.get("set-cookie", "")
            known = {k: v for k, v in dict(c.cookies).items() if k == "wl_known"}
        for i in range(33):  # wrong passwords from many addresses spend the shared budget
            async with _guest(app, f"198.51.100.{i + 1}") as g:
                await g.post("/login", data={"password": "wrong-password-xx"}, headers={"Origin": "http://wl.example"})
        async with _guest(app, "203.0.113.200") as fresh:  # a browser nobody has seen: locked with everybody
            r = await fresh.post("/login", data={"password": PASSWORD}, headers={"Origin": "http://wl.example"})
            assert r.status_code == 429
        async with _guest(app, "203.0.113.201") as back:  # the operator's browser, from a new address
            back.cookies.update(known)
            r = await back.post("/login", data={"password": PASSWORD}, headers={"Origin": "http://wl.example"})
            assert r.status_code == 303
            back.cookies.clear()
            back.cookies.set("wl_known", "forged.value.here")
            r = await back.post("/login", data={"password": PASSWORD}, headers={"Origin": "http://wl.example"})
            assert r.status_code == 429  # the marker is signed

    asyncio.run(run())


def test_no_trailing_slash_redirect_and_no_crash_on_huge_numbers(make_client, fake_bw):
    app, _store, _settings = make_client()

    async def run():
        async with _guest(app, "198.51.100.9") as g:
            for path in ("/login/", "/i/" + "x" * 32 + "/"):
                r = await g.get(path)
                assert r.status_code == 404 and "location" not in r.headers
        async with await _proxied(app) as c:
            await login(c)
            r = await c.get("/?add=me&days=" + "9" * 5000)
            assert r.status_code == 200 and "content-security-policy" in r.headers

    asyncio.run(run())


def test_qr_code_is_not_drawn_for_overlong_text():
    from whitelister.app import QR_MAX_TEXT, qr_code

    assert qr_code("https://wl.example/i/" + "a" * (QR_MAX_TEXT - 21)) is not None
    assert qr_code("https://wl.example/i/" + "a" * (QR_MAX_TEXT - 20)) is None


def test_listing_by_hand_or_importing_lifts_a_links_removal_block(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        token = url.rsplit("/", 1)[1]
        for ip, how in (("198.51.100.71", "add"), ("198.51.100.72", "import")):
            async with _guest(app, ip) as g:
                assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            async with await _proxied(app) as c:
                await login(c)
                await c.post(f"/entries/{store.find(ip).id}/delete", data={"_csrf": _csrf((await c.get("/")).text)})
                csrf = _csrf((await c.get("/")).text)
                if how == "add":
                    await c.post("/entries", data={"network": ip, "label": "Back", "duration": "1", "_csrf": csrf})
                else:
                    body = json.dumps({"entries": [{"network": ip, "label": "Back", "expires_at": None}]})
                    r = await c.post("/import", data={"_csrf": csrf}, files={"file": ("w.json", body, "application/json")})
                    assert r.status_code == 303
            assert store.find(ip) is not None
            async with _guest(app, ip) as g:
                assert (await g.get(f"/i/{token}")).status_code == 200
                assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200, how

    asyncio.run(run())


def test_known_browser_still_has_its_own_lock_and_dies_with_the_password(env, fake_bw, tmp_path):
    from whitelister.app import create_app
    from whitelister.config import load_settings
    from whitelister.entries import EntryStore

    def build(password):
        env(WHITELISTER_PASSWORD=password, LOGIN_GLOBAL_BUDGET="30")
        return create_app(load_settings(), store=EntryStore(tmp_path / "w.sqlite3"))

    origin = {"Origin": "http://wl.example"}

    async def run():
        app = build(PASSWORD)
        async with await _proxied(app) as c:
            await login(c)
            known = {k: v for k, v in dict(c.cookies).items() if k == "wl_known"}
        async with _guest(app, "203.0.113.210") as g:  # the marker does not excuse the browser's own failures
            g.cookies.update(known)
            codes = [(await g.post("/login", data={"password": "wrong-password-xx"}, headers=origin)).status_code for _ in range(8)]
            assert codes[0] == 401 and codes[-1] == 429
            assert (await g.post("/login", data={"password": PASSWORD}, headers=origin)).status_code == 429
        app = build("another-long-password-1")
        for i in range(33):
            async with _guest(app, f"198.51.100.{i + 1}") as g:
                await g.post("/login", data={"password": "wrong-password-xx"}, headers=origin)
        async with _guest(app, "203.0.113.211") as g:  # a marker earned with the old password is worth nothing now
            g.cookies.update(known)
            assert (await g.post("/login", data={"password": "another-long-password-1"}, headers=origin)).status_code == 429

    asyncio.run(run())


def test_link_at_its_ceiling_is_exhausted_and_says_so(make_client, fake_bw, monkeypatch):
    import whitelister.entries as entries_mod

    monkeypatch.setattr(entries_mod, "INVITE_UNLIMITED_CEILING", 2)
    app, _store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), max_addresses="0")
            token = url.rsplit("/", 1)[1]
            for ip in ("198.51.100.81", "198.51.100.82"):
                async with _guest(app, ip) as g:
                    assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200
            async with _guest(app, "198.51.100.83") as g:
                r = await g.get(f"/i/{token}")
                assert QR_ASIDE not in r.text
                assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 409
            page = (await c.get("/")).text
            assert "2 addresses, the most one link can add" in page and "of 0 addresses" not in page

    asyncio.run(run())


# --- own address (home connection), 0.5.0 --------------------------------------------------------

SELF_URLS = "https://a.example/ip https://b.example/ip https://c.example/ip"


def _self_app(make_client, answers, **env_over):
    """An app whose three address services answer from ``answers`` (host -> body, int status or exception)."""
    from whitelister.app import create_app
    from whitelister.selfaddr import SelfAddress

    _plain, store, settings = make_client(SELF_ADDRESS="auto", SELF_ADDRESS_URLS=SELF_URLS, **env_over)

    def handler(request: httpx.Request) -> httpx.Response:
        answer = answers[request.url.host]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, text="nope")
        return httpx.Response(200, text=answer)

    refreshes = []
    auto = SelfAddress(
        settings, store, "Home", lambda: refreshes.append(1), client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    return create_app(settings, store=store, self_address=auto), store, auto, refreshes


def test_own_address_is_listed_extended_quietly_and_replaced_when_it_changes(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50\n", "b.example": "93.184.216.50", "c.example": "93.184.216.50\n"}
    _app, store, auto, refreshes = _self_app(make_client, answers)

    async def run():
        t0 = datetime.now(UTC).replace(microsecond=0)
        assert await auto.check(t0) is True
        e = store.find("93.184.216.50")
        assert e.created_by == "self" and e.label == "Home" and e.expires_at == t0 + timedelta(days=1) and refreshes == [1]
        stamp = e.updated_at
        assert await auto.check(t0 + timedelta(minutes=5)) is False  # same address: only the end moves
        e = store.find("93.184.216.50")
        assert e.expires_at == t0 + timedelta(days=1, minutes=5) and e.updated_at == stamp and refreshes == [1]
        assert [ev["action"] for ev in store.events_recent(5)] == ["self_add"]
        for host in answers:
            answers[host] = "93.184.216.77"
        assert await auto.check(t0 + timedelta(minutes=10)) is True  # new address: old one goes at once
        assert store.find("93.184.216.50") is None and store.find("93.184.216.77").created_by == "self"
        assert refreshes == [1, 1] and auto.status.address == "93.184.216.77" and auto.status.error is None

    asyncio.run(run())


def test_own_address_needs_agreeing_answers_and_keeps_the_last_state_otherwise(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": httpx.ConnectError("down")}
    _app, store, auto, refreshes = _self_app(make_client, answers)

    async def run():
        t0 = datetime.now(UTC)
        assert await auto.check(t0) is True  # two of three agree, the third is down
        before = store.find("93.184.216.50").expires_at
        cases = [
            ({"a.example": "93.184.216.50", "b.example": "151.101.1.1", "c.example": "151.101.1.2"}, "disagree"),  # no two agree
            ({"a.example": "151.101.1.1", "b.example": httpx.ConnectError("down"), "c.example": "93.184.216.50"}, "disagree"),  # one each
            ({"a.example": "93.184.216.50", "b.example": 500, "c.example": httpx.ReadTimeout("slow")}, "no_answer"),
            ({"a.example": "10.0.0.5", "b.example": "100.64.1.1", "c.example": "192.168.1.1"}, "no_answer"),  # not public
            (
                {"a.example": "2001:db8::1", "b.example": "<html>93.184.216.50</html>", "c.example": "93.184.216.50 93.184.216.51"},
                "no_answer",
            ),
            ({"a.example": "93.184.216.9" + " " * 100, "b.example": "9" * 5000, "c.example": ""}, "no_answer"),  # oversized, garbage
        ]
        for step, (new, code) in enumerate(cases, start=1):
            answers.update(new)
            assert await auto.check(t0 + timedelta(minutes=step)) is False
            assert auto.status.error == code, new
            assert [e.network for e in store.list()] == ["93.184.216.50"] and store.find("93.184.216.50").expires_at == before
        assert refreshes == [1] and auto.status.address == "93.184.216.50"

    asyncio.run(run())


def test_own_address_runs_out_without_checks_and_comes_back(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": "93.184.216.50"}
    _app, store, auto, refreshes = _self_app(make_client, answers)

    async def run():
        t0 = datetime.now(UTC) - timedelta(days=3)
        await auto.check(t0)
        now = datetime.now(UTC)
        assert store.active_networks(now) == []  # no successful check for a day: off the list by itself
        assert await auto.check(now) is True and store.active_networks(now) == ["93.184.216.50"] and refreshes == [1, 1]

    asyncio.run(run())


def test_own_address_leaves_an_operator_entry_alone(make_client, fake_bw):
    answers = {"a.example": "93.184.216.9", "b.example": "93.184.216.9", "c.example": "93.184.216.9"}
    app, store, auto, refreshes = _self_app(make_client, answers)

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            await c.post(
                "/entries",
                data={"network": "93.184.216.9", "label": "Mine", "duration": "forever", "_csrf": _csrf((await c.get("/")).text)},
            )
        assert await auto.check() is False
        mine = store.find("93.184.216.9")
        assert mine.label == "Mine" and mine.expires_at is None and mine.created_by != "self" and refreshes == []
        for host in answers:
            answers[host] = "93.184.216.77"
        await auto.check()
        assert store.find("93.184.216.9") is not None  # the operator's entry is not the automation's to remove
        assert store.find("93.184.216.77").created_by == "self"

    asyncio.run(run())


def test_automatic_entry_cannot_be_changed_by_hand_link_or_import(make_client, fake_bw):
    answers = {"a.example": "93.184.216.9", "b.example": "93.184.216.9", "c.example": "93.184.216.9"}
    app, store, auto, _refreshes = _self_app(make_client, answers)

    async def run():
        await auto.check()
        auto_entry = store.find("93.184.216.9")
        async with _guest(app, "93.184.216.9") as c:  # the operator sits on the home connection (93.184.216.9)
            await login(c)
            page = (await c.get("/")).text
            assert "kept on the list automatically" in page and "quick-extend" not in page.split("<main")[-1].split("entry-row")[0]
            assert 'class="chip auto-badge"' in page and f'action="/entries/{auto_entry.id}/delete"' not in page
            assert "Home connection 93.184.216.9, last checked" in page
            assert (await c.get("/whoami")).json()["note"].startswith("This is the home connection")
            for path, data in ((f"/entries/{auto_entry.id}/delete", {}), (f"/entries/{auto_entry.id}/extend", {"duration": "forever"})):
                await c.post(path, data={**data, "_csrf": _csrf((await c.get("/")).text)})
                assert "kept automatically" in (await c.get("/")).text
            assert store.find("93.184.216.9").expires_at == auto_entry.expires_at
            export = (await c.get("/export")).json()
            assert export["entries"] == []
            body = json.dumps({"entries": [{"network": "93.184.216.9", "label": "Sneaky", "expires_at": None}]})
            await c.post("/import", data={"_csrf": _csrf((await c.get("/")).text)}, files={"file": ("w.json", body, "application/json")})
            assert store.find("93.184.216.9").created_by == "self" and store.find("93.184.216.9").label == "Home"
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), max_addresses="1")
        token = url.rsplit("/", 1)[1]
        async with _guest(app, "93.184.216.9") as g:  # a guest in the house
            r = await g.get(f"/i/{token}")
            assert "it is the home connection" in r.text and QR_ASIDE not in r.text and "<button" not in r.text
            r = await g.post(f"/i/{token}", headers=HDR)
            assert r.status_code == 200 and "it is the home connection" in r.text
        assert store.find("93.184.216.9").expires_at == auto_entry.expires_at
        async with _guest(app, "93.184.216.9") as c:
            await login(c)
            assert "0 of 1 addresses used" in (await c.get("/")).text  # nothing spent

    asyncio.run(run())


def test_a_link_takes_over_a_lapsed_automatic_entry(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": "93.184.216.50"}
    app, store, auto, _refreshes = _self_app(make_client, answers)

    async def run():
        await auto.check(datetime.now(UTC) - timedelta(days=2))  # lapsed: the house had this address two days ago
        for host in answers:
            answers[host] = httpx.ConnectError("down")
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        async with _guest(app, "93.184.216.50") as g:
            assert (await g.post("/i/" + url.rsplit("/", 1)[1], headers=HDR)).status_code == 200
        e = store.find("93.184.216.50")
        assert e.created_by == "invite:Tax advisor" and e.expires_at - datetime.now(UTC) > timedelta(days=13)

    asyncio.run(run())


def test_own_address_is_off_by_default_and_its_settings_are_checked(make_client, fake_bw):
    from whitelister.config import ConfigError

    app, _store, settings = make_client()
    assert settings.self_address is False and len(settings.self_address_urls) == 3
    assert app.state.self_address.enabled is False

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            assert "self-status" not in (await c.get("/")).text.split("</style>")[-1]

    asyncio.run(run())
    for bad in (
        {"SELF_ADDRESS": "maybe"},
        {"SELF_ADDRESS_URLS": "http://a.example https://b.example"},
        {"SELF_ADDRESS_URLS": "https://only.example"},
    ):
        with pytest.raises(ConfigError):
            make_client(**bad)


def test_own_address_services_must_be_distinct_valid_https_hosts(make_client, fake_bw):
    from whitelister.config import ConfigError

    for bad in (
        "https://a.example/1 https://a.example/2",  # one operator answering twice
        "https://a.example https://A.example.",
        "https://[::1 https://b.example",
        "https:// https://b.example",
        "https://user:pw@a.example https://b.example",
        "ftp://a.example https://b.example",
    ):
        with pytest.raises(ConfigError):
            make_client(SELF_ADDRESS_URLS=bad)


def test_own_address_ignores_compressed_redirected_and_slow_answers(make_client, fake_bw, monkeypatch):
    import gzip

    import whitelister.selfaddr as selfaddr

    monkeypatch.setattr(selfaddr, "ASK_DEADLINE", 0.2)
    _app, store, auto, _refreshes = _self_app(make_client, {})

    async def slow(_request):
        await asyncio.sleep(5)
        return httpx.Response(200, text="93.184.216.50")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["accept-encoding"] == "identity"
        if request.url.host == "a.example":
            return httpx.Response(200, content=gzip.compress(b"93.184.216.50"), headers={"Content-Encoding": "gzip"})
        if request.url.host == "b.example":
            return httpx.Response(302, headers={"Location": "https://c.example/ip"}, text="93.184.216.50")
        return httpx.Response(200, text="93.184.216.50")

    async def run():
        auto._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        assert await auto.check() is False and auto.status.error == "no_answer" and store.list() == []  # only c counts
        auto._ask = lambda url: slow(url)  # every service drips
        started = time.monotonic()
        assert await auto.check() is False and auto.status.error == "no_answer"
        assert time.monotonic() - started < 2

    asyncio.run(run())


def test_own_address_change_on_a_full_list_and_over_a_lapsed_foreign_entry(make_client, fake_bw, monkeypatch):
    import whitelister.entries as entries_mod

    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": "93.184.216.50"}
    app, store, auto, _refreshes = _self_app(make_client, answers)

    async def run():
        now = datetime.now(UTC)
        await auto.check(now)
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        token = url.rsplit("/", 1)[1]
        store.upsert("192.0.2.1", "op", None, now, created_by="op")
        monkeypatch.setattr(entries_mod, "_MAX_ENTRIES", 2)  # full
        store.invite_touch_address(1, "93.184.216.50", now)  # a link once saw the old address
        for host in answers:
            answers[host] = "93.184.216.77"
        assert await auto.check(now) is True  # the old row goes first, so the new address fits
        assert sorted(e.network for e in store.list()) == ["192.0.2.1", "93.184.216.77"]
        assert store.invite_address_state(1, "93.184.216.50") == "known"  # no removal mark: the operator removed nothing
        monkeypatch.setattr(entries_mod, "_MAX_ENTRIES", 5000)
        # the next address has a lapsed entry of a link: it is off the list, so the automation takes the row
        store.upsert("93.184.216.99", "Guest", now - timedelta(hours=1), now - timedelta(days=2), created_by="invite:Guest")
        for host in answers:
            answers[host] = "93.184.216.99"
        assert await auto.check(now) is True and auto.status.error is None
        e = store.find("93.184.216.99")
        assert e.created_by == "self" and not e.is_expired(now) and store.active_networks(now) == ["192.0.2.1", "93.184.216.99"]
        assert token  # the link itself stays open

    asyncio.run(run())


def test_operator_can_take_the_automatic_entry_over_and_switching_off_removes_it(env, fake_bw, tmp_path):
    from whitelister.app import create_app
    from whitelister.config import load_settings
    from whitelister.entries import EntryStore
    from whitelister.selfaddr import SelfAddress

    def build(mode):
        env(SELF_ADDRESS=mode, SELF_ADDRESS_URLS=SELF_URLS)
        settings = load_settings()
        store = EntryStore(tmp_path / "w.sqlite3")
        mock = httpx.AsyncClient(transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="93.184.216.9")))
        auto = SelfAddress(settings, store, "Home", lambda: None, client=mock)
        return create_app(settings, store=store, self_address=auto), store, auto

    async def run():
        app, store, auto = build("auto")
        await auto.check()
        store.upsert("93.184.216.10", "Home", datetime.now(UTC) + timedelta(days=1), datetime.now(UTC), created_by="self")
        async with _guest(app, "93.184.216.9") as c:  # adding the address by hand makes the entry the operator's
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            await c.post("/entries", data={"network": "93.184.216.9", "label": "Mine", "duration": "forever", "_csrf": csrf})
        mine = store.find("93.184.216.9")
        assert mine.created_by != "self" and mine.expires_at is None and mine.label == "Mine"
        await auto.check()
        assert store.find("93.184.216.9").expires_at is None  # and the automation respects that
        store.close()
        app, store, auto = build("off")  # switched off: what the automation still holds goes at start
        assert store.find("93.184.216.10") is None and store.find("93.184.216.9").label == "Mine"
        assert [ev["action"] for ev in store.events_recent(1)] == ["self_remove"]

    asyncio.run(run())


def test_own_address_loop_starts_checks_and_stops(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": "93.184.216.50"}
    _app, store, auto, refreshes = _self_app(make_client, answers)

    async def run():
        await auto.start()
        for _ in range(50):
            if refreshes:
                break
            await asyncio.sleep(0.02)
        assert refreshes == [1] and store.find("93.184.216.50") is not None
        await auto.stop()
        assert auto._task.done()

    asyncio.run(run())


# --- hardening after an outside review (0.5.2) ---------------------------------------------------


def test_redemption_is_one_atomic_step_and_parallel_requests_cannot_pass_the_budget(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), max_addresses="1")
        token = url.rsplit("/", 1)[1]

        async def one(i):
            async with _guest(app, f"198.51.100.{i}") as g:
                return (await g.post(f"/i/{token}", headers=HDR)).status_code

        codes = await asyncio.gather(*(one(i) for i in range(1, 41)))
        assert sorted(codes) == [200] + [409] * 39 and store.count() == 1

    asyncio.run(run())


def test_store_steps_are_atomic_and_roll_back(tmp_path):
    from whitelister.entries import EntryStore

    store = EntryStore(tmp_path / "a.sqlite3")
    now = datetime.now(UTC)
    with pytest.raises(RuntimeError), store.atomic():
        store.upsert("192.0.2.1", "a", None, now, created_by="op")
        with store.atomic():  # nested: still one step
            store.upsert("192.0.2.2", "b", None, now, created_by="op")
        raise RuntimeError("boom")
    assert store.count() == 0
    with store.atomic():
        store.upsert("192.0.2.3", "c", None, now, created_by="op")
    assert store.count() == 1


def test_import_is_all_or_nothing(make_client, fake_bw, monkeypatch):
    import whitelister.entries as entries_mod

    monkeypatch.setattr(entries_mod, "_MAX_ENTRIES", 2)
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            body = json.dumps({"entries": [{"network": f"192.0.2.{n}", "label": "x", "expires_at": None} for n in (1, 2, 3)]})
            await c.post("/import", data={"_csrf": _csrf((await c.get("/")).text)}, files={"file": ("w.json", body, "application/json")})
        assert store.count() == 0 and store.events_recent(5) == []  # the third row did not fit: none is kept

    asyncio.run(run())


def test_throttle_makes_room_without_lifting_active_locks():
    from whitelister.security import LoginThrottle

    throttle = LoginThrottle(3, 30, global_budget=None)
    now = 1000.0
    for _ in range(3):
        throttle.record_failure("victim", now)
    assert throttle.retry_after("victim", now) > 0
    for i in range(LoginThrottle.MAX_TRACKED + 500):  # a flood of other keys with one failure each
        throttle.record_failure(f"k{i}", now + 1)
    assert throttle.retry_after("victim", now + 2) > 0  # still locked
    assert len(throttle._state) <= LoginThrottle.MAX_TRACKED


def test_odd_host_headers_are_refused_and_origin_scheme_counts(make_client, fake_bw):
    app, _store, _settings = make_client(COOKIE_SECURE="yes")

    async def run():
        transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 40000))
        for host, code in (
            ("wl.example", 200),
            ("wl.example:8443", 200),
            ("[2001:db8::1]:8080", 200),
            ("127.0.0.1:8080", 200),
            ('wl.example"><x', 400),
            ("a b", 400),
            ("evil.example/path", 400),
            ("x" * 300, 400),
            ("-bad.example", 400),
        ):
            async with httpx.AsyncClient(
                transport=transport, base_url="http://t", headers={"Host": host, "X-Forwarded-For": "203.0.113.9"}
            ) as c:
                assert (await c.get("/login")).status_code == code, host
        async with httpx.AsyncClient(
            transport=transport, base_url="http://t", headers={"Host": "wl.example", "X-Forwarded-For": "203.0.113.9"}
        ) as c:
            r = await c.post("/login", data={"password": PASSWORD}, headers={"Origin": "http://wl.example"})
            assert r.status_code == 403  # the plain-http twin is not the same origin
            r = await c.post("/login", data={"password": PASSWORD}, headers={"Origin": "https://wl.example"})
            assert r.status_code == 303

    asyncio.run(run())


def test_refused_list_requests_are_audited_but_not_once_per_request(make_client, fake_bw, caplog):
    app, _store, _settings = make_client(LIST_TOKEN="list-token-0123456789")

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("203.0.113.5", 1)), base_url="http://t") as c:
            with caplog.at_level("INFO"):
                for _ in range(5):
                    assert (await c.get("/ips.txt")).status_code == 403
        denied = [r.getMessage() for r in caplog.records if "list.denied" in r.getMessage()]
        assert len(denied) == 1 and '"reason": "network"' in denied[0] and "list-token" not in denied[0]

    asyncio.run(run())


def test_a_malformed_password_hash_is_reported_at_start(make_client, fake_bw):
    from whitelister.config import ConfigError
    from whitelister.security import hash_password

    good = hash_password("a-long-enough-password")
    _app, _store, settings = make_client(WHITELISTER_PASSWORD=None, WHITELISTER_PASSWORD_HASH=good)
    assert settings.password_hash == good
    for bad in ("pbkdf2_sha256$600000$...", good.replace("pbkdf2_sha256", "md5"), good[:-6], "plain-password-by-mistake"):
        with pytest.raises(ConfigError):
            make_client(WHITELISTER_PASSWORD=None, WHITELISTER_PASSWORD_HASH=bad)


# --- audit run-4 (0.5.3) -------------------------------------------------------------------------


def test_one_address_service_can_neither_win_nor_veto(make_client, fake_bw):
    answers = {"a.example": "93.184.216.50", "b.example": "93.184.216.50", "c.example": "151.101.1.1"}
    _app, store, auto, _refreshes = _self_app(make_client, answers)

    async def run():
        assert await auto.check() is True  # two agree, one names something else: the two count
        assert [e.network for e in store.list()] == ["93.184.216.50"] and auto.status.error is None
        answers.update({"a.example": "151.101.1.9", "b.example": httpx.ConnectError("down")})  # now it is 1 against 1
        assert await auto.check() is False and auto.status.error == "disagree"
        assert [e.network for e in store.list()] == ["93.184.216.50"]

    asyncio.run(run())


def test_links_do_not_list_internal_shared_or_proxy_addresses(make_client, fake_bw):
    app, store, _settings = make_client()

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        token = url.rsplit("/", 1)[1]
        internal = ("192.168.1.20", "172.20.0.1", "100.64.3.4", "169.254.7.7", "10.0.0.77", "fd00::5", "fe80::1", "192.0.0.2", "198.18.0.5")
        for ip in (*internal, "2001:0:53aa:64c::1", "2002:c000:204::1", "64:ff9b::c000:204"):
            async with _guest(app, ip) as g:
                r = await g.get(f"/i/{token}")
                assert r.status_code == 200 and "<button" not in r.text, ip
                assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 400, ip
        assert store.count() == 0
        async with _guest(app, "198.51.100.30") as g:  # an ordinary public address still works
            assert (await g.post(f"/i/{token}", headers=HDR)).status_code == 200

    asyncio.run(run())


def test_link_prefix_for_ipv6_is_a_setting(make_client, fake_bw):
    from whitelister.config import ConfigError

    app, store, _settings = make_client(INVITE_PREFIX_V6="128")

    async def run():
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
        async with _guest(app, "2a01:db8:1:2::77") as g:
            assert (await g.post("/i/" + url.rsplit("/", 1)[1], headers=HDR)).status_code == 200
        assert [e.network for e in store.list()] == ["2a01:db8:1:2::77"]

    asyncio.run(run())
    with pytest.raises(ConfigError):
        make_client(INVITE_PREFIX_V6="48")


def test_link_period_never_exceeds_the_limit_that_applies_today(env, fake_bw, tmp_path):
    from whitelister.app import create_app
    from whitelister.config import load_settings
    from whitelister.entries import EntryStore

    def build(max_days):
        env(MAX_DAYS=max_days)
        return create_app(load_settings(), store=EntryStore(tmp_path / "w.sqlite3"))

    async def run():
        app = build("365")
        async with await _proxied(app) as c:
            await login(c)
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text), access_days="30")
        app = build("7")  # the operator tightened the limit after the link was made
        async with _guest(app, "198.51.100.31") as g:
            assert (await g.post("/i/" + url.rsplit("/", 1)[1], headers=HDR)).status_code == 200
        left = app.state.store.find("198.51.100.31").expires_at - datetime.now(UTC)
        assert timedelta(days=6) < left <= timedelta(days=7)

    asyncio.run(run())


def test_sessions_end_on_the_first_start_that_records_the_password(env, fake_bw, tmp_path):
    from whitelister.app import CREDENTIAL_KEY, create_app
    from whitelister.config import load_settings
    from whitelister.entries import EntryStore

    async def run():
        store = EntryStore(tmp_path / "w.sqlite3")
        app = create_app(load_settings(), store=store)
        async with await _proxied(app) as c:
            await login(c)
            cookies = dict(c.cookies)
        store._conn.execute("DELETE FROM meta WHERE key = ?", (CREDENTIAL_KEY,))  # as a database from before 0.4.7
        app = create_app(load_settings(), store=store)
        async with await _proxied(app) as c:
            c.cookies.update(cookies)
            assert (await c.get("/")).status_code == 303

    asyncio.run(run())


def test_a_shared_address_cannot_lock_out_a_known_browser_or_a_valid_link(make_client, fake_bw):
    app, _store, _settings = make_client()
    origin = {"Origin": "http://wl.example"}

    async def run():
        async with _guest(app, "198.51.100.40") as c:
            r = await c.post("/login", data={"password": PASSWORD}, headers=origin)
            assert r.status_code == 303
            url, _ = await _make_invite(c, _csrf((await c.get("/")).text))
            known = {k: v for k, v in dict(c.cookies).items() if k == "wl_known"}
        token = url.rsplit("/", 1)[1]
        async with _guest(app, "198.51.100.40") as other:  # somebody else on the same address
            for _ in range(6):
                await other.post("/login", data={"password": "wrong-password-xx"}, headers=origin)
                await other.get("/i/" + "x" * 32)
            assert (await other.post("/login", data={"password": PASSWORD}, headers=origin)).status_code == 429
            assert (await other.get("/i/" + "y" * 32)).status_code == 429  # wrong tokens stay throttled
            assert (await other.get(f"/i/{token}")).status_code == 200  # the valid link is its own credential
        async with _guest(app, "198.51.100.40") as back:
            back.cookies.update(known)
            assert (await back.post("/login", data={"password": PASSWORD}, headers=origin)).status_code == 303

    asyncio.run(run())


def test_no_shared_login_lock_by_default(make_client, fake_bw):
    app, _store, settings = make_client()
    assert settings.login_global_budget == 0

    async def run():
        for i in range(40):
            async with _guest(app, f"198.51.100.{i + 1}") as g:
                await g.post("/login", data={"password": "wrong-password-xx"}, headers={"Origin": "http://wl.example"})
        async with _guest(app, "203.0.113.200") as fresh:
            r = await fresh.post("/login", data={"password": PASSWORD}, headers={"Origin": "http://wl.example"})
            assert r.status_code == 303

    asyncio.run(run())


def test_import_needs_the_session_before_the_body_and_odd_charsets_are_refused(make_client, fake_bw):
    app, store, _settings = make_client()
    body = json.dumps({"entries": [{"network": "192.0.2.1", "label": "x", "expires_at": None}]})

    async def run():
        async with _guest(app, "198.51.100.50") as g:  # no session: redirected, nothing parsed or stored
            r = await g.post("/import", data={"_csrf": "x"}, files={"file": ("w.json", body, "application/json")})
            assert r.status_code == 303 and r.headers["location"] == "/login" and store.count() == 0
            odd = (
                "multipart/form-data; boundary=b; charset=punycode",
                'application/x-www-form-urlencoded; charset="utf-7"',
                "application/x-www-form-urlencoded; charset=utf-8; charset=utf-7",  # the parser takes the last one
                'multipart/form-data; boundary="b; charset=utf-8"; charset=punycode',
                "application/x-www-form-urlencoded;CHARSET = UTF-16",
            )
            for ctype in odd:
                r = await g.post("/login", content=b"password=x", headers={"Content-Type": ctype, "Origin": "http://wl.example"})
                assert r.status_code == 415, ctype
            r = await g.post("/login", content=b"password=x", headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"})
            assert r.status_code == 401
        async with await _proxied(app) as c:
            await login(c)
            csrf = _csrf((await c.get("/")).text)
            assert (await c.post("/import", data={"_csrf": csrf})).status_code == 303 and store.count() == 0  # no file
            assert (await c.post("/import", data={"_csrf": "bad"}, files={"file": ("w.json", body, "application/json")})).status_code == 303
            assert store.count() == 0
            await c.post("/import", data={"_csrf": csrf}, files={"file": ("w.json", body, "application/json")})
            assert store.count() == 1

    asyncio.run(run())


def test_proxy_metadata_closes_the_list_and_a_silent_proxy_is_no_client(make_client, fake_bw):
    from whitelister.security import resolve_client_ip

    app, _store, settings = make_client(CLIENT_IP_HEADER="CF-Connecting-IP")
    assert resolve_client_ip("10.0.0.5", {}, settings.trusted_proxies, "CF-Connecting-IP") == (None, True)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.0.0.3", 1)), base_url="http://t") as c:
            assert (await c.get("/ips.txt")).status_code == 200
            for name in ("CF-Connecting-IP", "Via", "X-Forwarded-Port", "X-Real-IP"):
                assert (await c.get("/ips.txt", headers={name: "198.51.100.1"})).status_code == 403, name
            r = await c.post("/login", data={"password": PASSWORD})  # through the proxy, but it names no client
            assert r.status_code == 403

    asyncio.run(run())


def test_second_backfill_sees_a_removal_that_is_not_the_latest_line(tmp_path):
    import sqlite3

    from whitelister.entries import EntryStore

    path = tmp_path / "old.sqlite3"
    store = EntryStore(path)
    t0 = datetime.now(UTC) - timedelta(days=5)
    a = store.invite_create("a" * 64, "A", t0 + timedelta(days=30), 14, 5, t0, "op")
    b = store.invite_create("b" * 64, "B", t0 + timedelta(days=30), 14, 5, t0, "op")
    for net in ("198.51.100.60", "198.51.100.61", "198.51.100.62"):
        store.invite_touch_address(a.id, net, t0)
    store.event_add("delete", "198.51.100.60", "", "op", t0 + timedelta(days=1))  # removed, then another link re-added it,
    store.invite_touch_address(b.id, "198.51.100.60", t0 + timedelta(days=2))
    store.event_add("invite_redeem", "198.51.100.60", "B", "", t0 + timedelta(days=2))
    store.event_add("expire", "198.51.100.60", "", "", t0 + timedelta(days=3))  # ... and that ran out
    store.event_add("delete", "198.51.100.61", "", "op", t0 + timedelta(days=1))  # removed, then listed by hand again
    store.event_add("add", "198.51.100.61", "", "op", t0 + timedelta(days=2))
    store.event_add("expire", "198.51.100.61", "", "", t0 + timedelta(days=3))
    store.event_add("expire", "198.51.100.62", "", "", t0 + timedelta(days=3))  # simply ran out
    store.close()
    raw = sqlite3.connect(path)
    raw.execute("DELETE FROM meta WHERE key = 'removed_backfill_2'")
    raw.execute("UPDATE invite_addresses SET removed_at = NULL")
    raw.commit()
    raw.close()

    store = EntryStore(path)
    assert store.invite_address_state(a.id, "198.51.100.60") == "removed"
    assert store.invite_address_state(b.id, "198.51.100.60") == "known"  # that link added it after the removal
    assert store.invite_address_state(a.id, "198.51.100.61") == "known"
    assert store.invite_address_state(a.id, "198.51.100.62") == "known"


def test_dropping_the_marker_buys_no_second_set_of_tries(make_client, fake_bw):
    app, _store, _settings = make_client()
    origin = {"Origin": "http://wl.example"}

    async def run():
        async with _guest(app, "198.51.100.70") as c:
            assert (await c.post("/login", data={"password": PASSWORD}, headers=origin)).status_code == 303
            known = {k: v for k, v in dict(c.cookies).items() if k == "wl_known"}
        async with _guest(app, "198.51.100.70") as g:
            g.cookies.update(known)
            for _ in range(4):
                await g.post("/login", data={"password": "wrong-password-xx"}, headers=origin)
            g.cookies.clear()  # without the marker the address is locked just the same
            assert (await g.post("/login", data={"password": PASSWORD}, headers=origin)).status_code == 429

    asyncio.run(run())


def test_get_with_an_odd_charset_is_not_refused_and_quorum_with_four_services(make_client, fake_bw):
    app, _store, _settings = make_client()

    async def run():
        async with _guest(app, "198.51.100.71") as g:
            assert (await g.get("/login", headers={"Content-Type": "text/plain; charset=iso-8859-1"})).status_code == 200

    asyncio.run(run())
    from whitelister.selfaddr import AddressLookupError, SelfAddress

    urls = "https://a.example/ip https://b.example/ip https://c.example/ip https://d.example/ip"
    _a, store, settings = make_client(SELF_ADDRESS="auto", SELF_ADDRESS_URLS=urls)
    answers = {}
    mock = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=answers[r.url.host])))
    auto = SelfAddress(settings, store, "Home", lambda: None, client=mock)

    async def quorum():
        answers.update({"a.example": "93.184.216.1", "b.example": "93.184.216.1", "c.example": "93.184.216.1", "d.example": "151.101.1.1"})
        assert await auto.lookup() == "93.184.216.1"  # three of four
        answers.update({"c.example": "151.101.1.1"})  # two against two: nobody wins
        with pytest.raises(AddressLookupError):
            await auto.lookup()
        answers.update({"c.example": "151.101.1.2"})  # two, one, one: two are not the majority of four
        with pytest.raises(AddressLookupError):
            await auto.lookup()

    asyncio.run(quorum())
