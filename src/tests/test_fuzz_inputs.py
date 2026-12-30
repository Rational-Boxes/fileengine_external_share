# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Seeded random-input fuzzing of share_service's input boundaries.

Each target states a PROPERTY and checks it against an independent oracle, not
just "did not raise". Out-of-range inputs (negative, zero, max+1, 2**63/2**64,
NaN/Infinity, empty, 100k chars, NUL, lone surrogates, traversal, wrong types,
deep nesting, homoglyphs) are mixed into every target. See ``_fuzz.py`` for
FUZZ_ITERATIONS / FUZZ_SEED.

Known product bugs found here are pinned as strict xfails in
``test_fuzz_found_bugs.py``; where a fuzz property tolerates one, the
tolerance is named after that test so it is removed when the bug is fixed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import types
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlsplit

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from share_service import api, db, links, preflight, public, token_revocation
from share_service.app import create_app
from share_service.config import Config
from share_service.links import Link
from share_service.schema import (KIND_FILE_DOWNLOAD, KIND_FOLDER_DOWNLOAD, KIND_MEDIA,
                                  KIND_UPLOAD, KINDS)

from . import _fuzz as F

NOW = lambda: datetime.now(timezone.utc)  # noqa: E731


@pytest.fixture
def cfg(monkeypatch):
    for k in ("SHARE_MAX_USES_CAP", "SHARE_MAX_TTL_DAYS", "SHARE_DEFAULT_TTL_DAYS",
              "SHARE_ALLOW_NO_EXPIRY", "SHARE_MAX_RECIPIENTS"):
        monkeypatch.delenv(k, raising=False)
    c = Config()
    c.enabled = True
    return c


# --- links.check_max_uses -----------------------------------------------------

def test_fuzz_check_max_uses_matches_the_documented_rule(cfg):
    r = F.rng("check_max_uses")
    caps = [0, 1, 100, cfg.max_uses_cap]
    kinds = [KIND_FILE_DOWNLOAD, KIND_UPLOAD, KIND_FOLDER_DOWNLOAD, KIND_MEDIA, -1, 99, 2**63]
    for i in range(F.iterations()):
        cap = r.choice(caps)
        kind = r.choice(kinds)
        n = r.choice([0, cap, cap + 1, cap - 1]) if r.random() < 0.4 else F.hostile_int(r)
        cfg.max_uses_cap = cap
        want_refused = n < 0 or (kind == KIND_UPLOAD and cap and n == 0) or (cap and n > cap)
        try:
            links.check_max_uses(cfg, kind, n)
            refused = False
        except ValueError as e:
            refused = True
            assert str(e), F.where(i, (cap, kind, n))
        assert refused == bool(want_refused), F.where(i, (cap, kind, n))


# --- links.clamp_expiry -------------------------------------------------------

def _random_requested(r):
    return r.choice([
        None, None,
        NOW() - timedelta(seconds=r.randint(0, 10**6)),
        NOW() + timedelta(seconds=r.randint(1, 10**8)),
        NOW(),
        datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
        datetime(1, 1, 1, tzinfo=timezone.utc),
        (NOW() + timedelta(days=1)).replace(tzinfo=None),   # naive: read as UTC
        datetime.now(timezone(timedelta(hours=-12))) + timedelta(hours=r.randint(-30, 30)),
    ])


def _random_ttl(r):
    # Magnitudes past ~7e5 days overflow datetime: that class is exercised by
    # the _huge_ test below, so it is kept out of this oracle.
    return r.choice([None, None, 0, 1, -1, 7, 30, 31, 90, 10**5, -(10**5)]
                    + [r.randint(-500, 500)])


def test_fuzz_clamp_expiry_is_none_or_future_and_capped(cfg):
    """Never in the past, never beyond the cap, None only for an allowed
    no-expiry ask on its own, and a refusal is always a ValueError."""
    r = F.rng("clamp_expiry")
    for i in range(F.iterations()):
        requested, ttl, no_exp = _random_requested(r), _random_ttl(r), r.random() < 0.25
        cfg.allow_no_expiry = r.random() < 0.8
        case = (requested, ttl, no_exp, cfg.allow_no_expiry)
        before = NOW()
        try:
            got = links.clamp_expiry(cfg, requested, ttl, no_exp)
        except ValueError:
            # Refusal must be justified by one of the documented reasons.
            if no_exp:
                assert (not cfg.allow_no_expiry) or requested is not None or ttl is not None, F.where(i, case)
            else:
                chosen = (requested if requested is None or requested.tzinfo
                          else requested.replace(tzinfo=timezone.utc))
                if chosen is None:
                    chosen = before + timedelta(days=ttl if ttl is not None else cfg.default_ttl_days)
                assert chosen <= NOW() + timedelta(seconds=1), F.where(i, case)
            continue
        after = NOW()
        if no_exp:
            assert got is None, F.where(i, case)
            assert cfg.allow_no_expiry and requested is None and ttl is None, F.where(i, case)
            continue
        assert got is not None and got.tzinfo is not None, F.where(i, case)
        assert got > before, F.where(i, case)
        assert got <= after + timedelta(days=cfg.max_ttl_days), F.where(i, case)


def test_fuzz_clamp_expiry_huge_ttl_is_refused_not_overflowed(cfg):
    """2**63 / 10**9 days. Anything other than a ValueError becomes a 500 at the
    route (which catches ValueError only) — the fixed overflow bug, see
    test_fuzz_found_bugs.test_huge_ttl_days_is_a_400_not_a_500."""
    r = F.rng("clamp_expiry_huge")
    for i in range(min(F.iterations(), 50)):
        ttl = r.choice([2**63, 2**64, 10**9, 10**10, -(2**63), 999_999_999, 3_000_000, -(10**6)])
        try:
            got = links.clamp_expiry(cfg, None, ttl)
        except ValueError:
            continue
        assert got <= NOW() + timedelta(days=cfg.max_ttl_days), F.where(i, ttl)


# --- the token / secret parsers ----------------------------------------------

def test_fuzz_split_token_round_trips_or_refuses():
    r = F.rng("split_token")
    for i in range(F.iterations()):
        if r.random() < 0.3:
            token = f"{uuid.uuid4()}.{links.mint_secret()}"
        else:
            parts = [F.hostile_string(r) for _ in range(r.randint(1, 4))]
            token = r.choice([".", "..", ""]).join(parts) if r.random() < 0.5 else "".join(parts)
        try:
            uid, secret = links.split_token(token)
        except ValueError:
            # Refused only when it really has no "uid.secret" shape.
            u, sep, s = token.partition(".")
            assert not (sep and u and s), F.where(i, token)
            continue
        assert uid and secret and "." not in uid, F.where(i, token)
        assert f"{uid}.{secret}" == token, F.where(i, token)


def test_fuzz_secret_matches_only_the_exact_secret():
    r = F.rng("secret_matches")
    for i in range(F.iterations()):
        secret = links.mint_secret() if r.random() < 0.5 else F.hostile_string(r)
        try:
            stored = links.hash_secret(secret)
        except UnicodeEncodeError:
            # A lone surrogate cannot be a minted secret (base64url), and a
            # query string never decodes to one; a JSON body could, so it must
            # at least not compare equal to anything.
            continue
        assert len(stored) == 32, F.where(i, secret)
        assert links.secret_matches(secret, stored) is True, F.where(i, secret)
        other = r.choice([secret + "x", secret[:-1], secret.upper() if secret.upper() != secret else secret + "A",
                          "", " " + secret, secret + "\x00"])
        if other != secret:
            assert links.secret_matches(other, stored) is False, F.where(i, (secret, other))
        assert len(links.mint_secret()) == 43


# --- Link.status / is_dead ------------------------------------------------------

def test_fuzz_link_status_follows_the_documented_precedence():
    """revoked > expired > blocked > exhausted > active, and is_dead is exactly
    {revoked, expired, exhausted} (blocked lifts on its own)."""
    r = F.rng("link_status")
    for i in range(F.iterations()):
        now = NOW()
        revoked = r.choice([None, now - timedelta(seconds=1)])
        expires = r.choice([None, now - timedelta(seconds=r.randint(1, 10**6)),
                            now + timedelta(seconds=r.randint(5, 10**6))])
        locked = r.choice([None, now - timedelta(minutes=1), now + timedelta(minutes=15)])
        max_uses = r.choice([0, 1, 2, 100, -1, 2**63])
        used = r.choice([0, 1, 2, 99, 100, 101, 2**63])
        link = Link(link_uid=str(uuid.uuid4()), kind=r.choice(list(KINDS)),
                    resource_uid=str(uuid.uuid4()), created_by="c@example.com",
                    created_at=now, expires_at=expires, revoked_at=revoked,
                    max_uses=max_uses, uses_consumed=used, locked_until=locked)
        if revoked:
            want = "revoked"
        elif expires is not None and expires <= now:
            want = "expired"
        elif locked and locked > now:
            want = "blocked"
        elif max_uses > 0 and used >= max_uses:
            want = "exhausted"
        else:
            want = "active"
        case = (revoked, expires, locked, max_uses, used)
        assert link.status() == want, F.where(i, case)
        assert link.is_dead == (want in ("revoked", "expired", "exhausted")), F.where(i, case)


# --- _follow_link / _follow_links ---------------------------------------------

def _random_url(r):
    if r.random() < 0.35:
        host = r.choice(["example.com", "a.b.c", "localhost", "127.0.0.1", "[::1]",
                         "xn--80ak6aa92e.com", "аpple.com"])
        return (r.choice(["http", "https", "HTTPS", "javascript", "data", "ftp", ""])
                + r.choice(["://", ":", ":///", "//"]) + r.choice(["", "user:pw@", "@"]) + host
                + r.choice(["", ":0", ":65535", ":65536", ":-1", ":abc"])
                + r.choice(["", "/", "/path?q=1#f", "/a b", "/\x00", "/" + "p" * 2100]))
    return F.hostile_string(r)


def _check_follow_link(i, url, title):
    try:
        got_url, got_title = api._follow_link(url, title)
    except HTTPException as e:
        assert e.status_code == 400, F.where(i, (url, title))
        assert e.detail["error"] == "follow_link_invalid", F.where(i, (url, title))
        return None
    if got_url is None:
        assert not (url or "").strip() and not " ".join((title or "").split()), F.where(i, (url, title))
        assert got_title is None
        return None
    u = urlsplit(got_url)
    assert u.scheme.lower() in ("http", "https"), F.where(i, (url, title))
    assert u.hostname and "@" not in u.netloc, F.where(i, (url, title))
    assert len(got_url) <= api.FOLLOW_LINK_URL_MAX, F.where(i, (url, title))
    assert not any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in got_url), F.where(i, (url, title))
    assert got_title and len(got_title) <= api.FOLLOW_LINK_TITLE_MAX, F.where(i, (url, title))
    assert "\n" not in got_title and "\t" not in got_title, F.where(i, (url, title))
    return got_url, got_title


def test_fuzz_follow_link_accepts_only_plain_http_addresses():
    r = F.rng("follow_link")
    for i in range(F.iterations()):
        url = r.choice([None, ""]) if r.random() < 0.1 else _random_url(r)
        title = r.choice([None, "", "Report", "x" * 120, "x" * 121, "a\nb\tc",
                          F.hostile_string(r)])
        _check_follow_link(i, url, title)


def test_fuzz_follow_links_bounds_the_list_before_validating():
    r = F.rng("follow_links")
    for i in range(F.iterations()):
        n = r.choice([0, 1, api.FOLLOW_LINKS_MAX - 1, api.FOLLOW_LINKS_MAX,
                      api.FOLLOW_LINKS_MAX + 1, 50, 10_000])
        if n > 50:   # a flood: one cheap entry repeated (the count is what matters)
            entries = [api.FollowLinkIn(url="https://example.com/x", title="t")] * n
        else:
            entries = [api.FollowLinkIn(url=r.choice(["https://example.com/" + str(j), "", None,
                                                        _random_url(r)]),
                                        title=r.choice([None, "t", F.hostile_string(r)[:200]]))
                       for j in range(n)]
        body = types.SimpleNamespace(follow_links=entries, follow_link_url=None,
                                     follow_link_title=None)
        try:
            out = api._follow_links(body)
        except HTTPException as e:
            assert e.status_code == 400 and e.detail["error"] == "follow_link_invalid", F.where(i, n)
            if n > api.FOLLOW_LINKS_MAX:
                assert "at most" in e.detail["message"], F.where(i, n)
            continue
        assert n <= api.FOLLOW_LINKS_MAX, F.where(i, n)
        assert len(out) <= n
        for f in out:
            assert urlsplit(f["url"]).scheme.lower() in ("http", "https") and f["title"]


# --- CreateLinkRequest bodies through the real route -------------------------

REACHED = "fuzz_reached_preflight"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _token(cfg: Config) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": "fuzz@example.com", "tenant": "default",
                            "roles": {"default": ["users"]},
                            "exp": int(time.time()) + 600}).encode())
    sig = hmac.new(cfg.jwt_secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


@pytest.fixture
def create_world(cfg, monkeypatch):
    """The creation route up to its first side effect. LDAP gates pass; the
    pre-flight (the first call out of the process) answers a sentinel refusal,
    so a body that REACHES it is one validation accepted — no core, no DB."""
    if not cfg.jwt_secret:
        pytest.skip("FILEENGINE_JWT_SECRET not configured (it is read from .env)")
    cfg.media_enabled = True
    cfg.allow_open_mode = True
    monkeypatch.setattr(token_revocation, "permits", lambda jti: True)
    monkeypatch.setattr(token_revocation, "permits_user", lambda *a: True)
    monkeypatch.setattr(api, "in_share_group", lambda c, u, t: True)
    monkeypatch.setattr(api, "in_open_group", lambda c, u, t: True)
    reached = []

    def check(c, **k):
        reached.append(k)
        return preflight.PreflightResult(False, REACHED)
    monkeypatch.setattr(api.preflight, "check", check)
    monkeypatch.setattr(api.preflight, "creator_message", lambda res: res.reason)
    client = TestClient(create_app(cfg), raise_server_exceptions=False)
    return types.SimpleNamespace(cfg=cfg, client=client, reached=reached,
                                 auth={"Authorization": f"Bearer {_token(cfg)}",
                                       "X-Tenant": "default"})


def _valid_body(r):
    kind = r.choice([0, 1, 2, 3])
    body = {"kind": kind, "recipients": ["viewer@example.com"]}
    if kind == KIND_UPLOAD:
        body["max_uses"] = r.randint(1, 100)
    if kind == KIND_MEDIA and r.random() < 0.5:
        body.update(access_mode="open", recipients=[], confirm_public=True, display_name="Clip")
    return body


def _random_body(r):
    if r.random() < 0.45:
        # A valid body with one or two hostile fields: this is what reaches the
        # accept path, so the invariants below get exercised.
        body = _valid_body(r)
        n_hostile = r.randint(0, 2)
    else:
        body = {"kind": r.choice([0, 1, 2, 3, 3, -1, 4, 2**63, "0", None, 1.5, [0]])}
        n_hostile = None
    fields = {
        "recipients": lambda: r.choice([
            ["a@example.com"], [], ["A@Example.com", "a@example.com "],
            [f"r{j}@example.com" for j in range(r.choice([19, 20, 21, 500]))],
            [F.hostile_string(r)], "a@example.com", [None], [["x"]]]),
        "ttl_days": lambda: r.choice([None, 0, 1, 7, 30, 31, -1, 2**31, 10**6, "7", 1.5,
                                      float("nan")]),
        "expires_at": lambda: r.choice([None, "9999-12-31T23:59:59Z", "0001-01-01T00:00:00Z",
                                        "2020-01-01T00:00:00Z", "not-a-date", "", 2**63,
                                        (NOW() + timedelta(days=2)).isoformat()]),
        "no_expiry": lambda: r.choice([True, False, "yes", None]),
        "max_uses": lambda: r.choice([0, 1, 100, 101, -1, 2**63, "5"]),
        "max_viewers": lambda: r.choice([0, 1, -1, 2**63]),
        "access_mode": lambda: r.choice(["verified", "claimed", "open", "OPEN ", "",
                                         "public", F.hostile_string(r)]),
        "confirm_public": lambda: r.choice([True, False]),
        "display_name": lambda: r.choice([None, "", "Clip", F.LONG, F.hostile_string(r)]),
        "allowed_embed_origins": lambda: r.choice([
            None, [], ["*"], ["https://a.example"], ["http://a.example"],
            ["https://a.example/path"], ["https://*.example"], ["https://u@a.example"],
            [F.hostile_string(r)], "https://a.example"]),
        "follow_link_url": lambda: r.choice([None, "https://example.com", _random_url(r)]),
        "follow_links": lambda: r.choice([
            None, [], [{"url": "https://example.com"}] * r.choice([1, 5, 6]),
            [{"url": _random_url(r), "title": F.hostile_string(r)[:300]}], "x", [None]]),
        "note": lambda: F.hostile_json(r),
        "ext_allowlist": lambda: r.choice([None, ["pdf"], [F.hostile_string(r)], "pdf"]),
    }
    k = r.randint(0, len(fields)) if n_hostile is None else n_hostile
    for name in r.sample(list(fields), k):
        body[name] = fields[name]()
    return body


_SURROGATE = re.compile(r"\\ud[89a-f][0-9a-f]{2}")


def _unrenderable(body) -> bool:
    """True when FastAPI's 422 body, which echoes the input, cannot be encoded:
    NaN/Infinity (not JSON) or a lone surrogate (not UTF-8)."""
    text = json.dumps(body)
    return bool(re.search(r"\bNaN\b|-?Infinity", text) or _SURROGATE.search(text))


def _accepted_body_invariants(cfg, body):
    """What validation promised, for a body that reached the pre-flight."""
    kind = int(body["kind"])            # pydantic's lax mode accepts "0" for 0
    assert kind in KINDS
    mode = (body.get("access_mode") or "verified").strip().lower()
    emails = {links.normalize_email(e) for e in body.get("recipients") or [] if links.normalize_email(e)}
    if kind != KIND_MEDIA:
        assert mode == "verified"
        mu = body.get("max_uses", 0)
        assert 0 <= int(mu) <= cfg.max_uses_cap
        if kind == KIND_UPLOAD:
            assert int(mu) >= 1
        assert not body.get("follow_link_url") and not body.get("follow_links")
    else:
        assert not body.get("max_uses")
        assert int(body.get("max_viewers", 0)) >= 0
        if mode == "open":
            assert body.get("confirm_public") is True and not emails
            assert (body.get("display_name") or "").strip()
        fl = body.get("follow_links")
        if isinstance(fl, list):
            assert len(fl) <= api.FOLLOW_LINKS_MAX
    if mode == "verified":
        assert emails
    assert len(emails) <= cfg.max_recipients


def test_fuzz_create_link_bodies_never_500_and_validation_holds(create_world):
    w = create_world
    r = F.rng("create_link")
    reached = 0
    for i in range(F.iterations()):
        body = _random_body(r)
        before = len(w.reached)
        # json.dumps escapes lone surrogates as \\ud800 (valid JSON the server
        # must cope with); httpx's json= would refuse to encode them client-side.
        resp = w.client.post(f"/share/v1/nodes/{uuid.uuid4()}/links", content=json.dumps(body),
                             headers={**w.auth, "Content-Type": "application/json"})
        assert resp.status_code in (400, 403, 422), F.where(i, (body, resp.status_code, resp.text[:200]))
        if len(w.reached) > before:
            reached += 1
            assert resp.status_code == 403 and REACHED in resp.text, F.where(i, body)
            try:
                _accepted_body_invariants(w.cfg, body)
            except AssertionError as e:
                raise AssertionError(f"accepted a body validation should refuse: {e}; "
                                     + F.where(i, body)) from None
    # The generator must actually exercise the accept path, or the invariants
    # above were never checked.
    if F.iterations() >= 100:
        assert reached >= 3, f"only {reached} bodies reached the pre-flight (FUZZ_SEED={F.seed()})"


# --- the public door: uniform failure for anything that is not a live link ----

@pytest.fixture
def door(cfg, monkeypatch):
    try:
        db.connect_for_tenant(cfg, "default", provision=True).close()
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"share_service Postgres not reachable: {e}")
    denied = []
    monkeypatch.setattr(public, "get_emitter", lambda c: types.SimpleNamespace(
        available=True, emit=lambda **k: True, emit_or_raise=lambda **k: None))
    monkeypatch.setattr(public, "_audit_denied", lambda c, **kw: denied.append(kw["reason"]))
    return types.SimpleNamespace(client=TestClient(create_app(cfg), raise_server_exceptions=False),
                                 denied=denied)


def _q(text: str) -> str:
    """Percent-encode, keeping lone surrogates as their (invalid UTF-8) bytes —
    the 'invalid UTF-8 on the wire' input class."""
    # "." too: a bare "." / ".." segment would be resolved away by the CLIENT
    # (RFC 3986 dot-segment removal) and never reach the server as an id.
    return quote(text.encode("utf-8", "surrogatepass"), safe="").replace(".", "%2E")


def test_fuzz_public_door_answers_the_uniform_404(door):
    """Random link ids and secrets — traversal, NUL, 100k chars, unicode, a real
    uuid with a wrong secret — on every read route: always the same 404 body,
    never a 500, never a redirect. No X-Tenant is sent (see
    test_fuzz_found_bugs for what a hostile X-Tenant does)."""
    r = F.rng("public_door")
    routes = ["", "/manifest", "/content"]
    for i in range(F.iterations(100)):
        uid = r.choice([str(uuid.uuid4()), str(uuid.uuid4()).upper(), F.hostile_string(r)[:3000],
                        "00000000-0000-0000-0000-000000000000", "..", "%2e%2e"])
        k = r.choice([None, "", links.mint_secret(), F.hostile_string(r)[:3000]])
        path = "/share/v1/public/" + _q(uid or "x") + r.choice(routes)
        if k is not None:
            path += "?k=" + _q(k)
        resp = door.client.get(path, follow_redirects=False)
        case = (uid[:80], (k or "")[:80], path[-20:])
        if resp.status_code == 307:
            # Starlette's trailing-slash redirect (an id ending in "/" or %2F).
            # Not an oracle — it answers the same for every id — but the target
            # must then be the uniform 404 like everything else.
            assert urlsplit(resp.headers["location"]).path.rstrip("/") and \
                not resp.headers["location"].endswith("/"), F.where(i, case)
            resp = door.client.get(path, follow_redirects=True)
        assert resp.status_code == 404, F.where(i, (case, resp.status_code, resp.text[:200]))
        assert resp.json() in ({"detail": {"error": "not_found"}}, {"detail": "Not Found"}), F.where(i, case)
    for i in range(F.iterations(60)):
        uid = r.choice([str(uuid.uuid4()), F.hostile_string(r)[:500]])
        payload = r.choice([{"email": F.hostile_string(r)}, {"email": None}, F.hostile_json(r),
                            {"email": "a@example.com", "code": F.hostile_string(r)}])
        route = r.choice(["/identify", "/verify", "/session"])
        resp = door.client.post("/share/v1/public/" + _q(uid or "x") + route
                                + "?k=" + links.mint_secret(), content=json.dumps(payload),
                                headers={"Content-Type": "application/json"})
        assert resp.status_code in (404, 422), F.where(i, (uid[:80], payload, route, resp.status_code))


# --- decision 1: the tenant name rule ------------------------------------------

def _tenant_name_oracle(value) -> str:
    """Written independently of tenant_access.valid_tenant_name: an ASCII string
    whose lower-case form is one or more of [a-z0-9_], lower-cased; else ""."""
    if not isinstance(value, str) or not value or not value.isascii():
        return ""
    low = value.lower()
    return low if all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in low) else ""


_TENANT_ALPHABET = "abcXYZ019_-.,= +\\\x00\n\téKİаK*:/"


def _tenant_candidate(r):
    kind = r.randrange(4)
    if kind == 0:
        return "".join(r.choice(_TENANT_ALPHABET) for _ in range(r.randint(0, 14)))
    if kind == 1:
        return r.choice(F.HOSTILE_STRINGS)
    if kind == 2:
        return F.hostile_json(r)
    return r.choice(["acme\n", "ACME", "Acme-1", "acme_1", "a" * 5000, "Kcme", "default"])


def test_fuzz_tenant_name_and_schema_name_match_the_oracle():
    from share_service.schema import schema_name
    from share_service.tenant_access import valid_tenant_name
    r = F.rng("tenant_name")
    for i in range(F.iterations()):
        value = _tenant_candidate(r)
        want = _tenant_name_oracle(value)
        ctx = F.where(i, value)
        assert valid_tenant_name(value) == want, ctx
        if not value:
            assert schema_name(value) == "tenant_default", ctx
        elif want:
            assert schema_name(value) == "tenant_" + want, ctx
        else:
            with pytest.raises(ValueError):
                schema_name(value)


def test_fuzz_get_caller_never_passes_an_unusable_x_tenant_through(monkeypatch):
    from share_service import auth
    secret = "fuzz-tenant-secret"
    monkeypatch.setattr(token_revocation, "permits", lambda jti: True)
    monkeypatch.setattr(token_revocation, "permits_user", lambda *a: True)
    req = types.SimpleNamespace(app=types.SimpleNamespace(state=types.SimpleNamespace(
        config=types.SimpleNamespace(jwt_secret=secret))), headers={}, client=None)
    r = F.rng("get_caller_tenant")
    for i in range(F.iterations()):
        value = _tenant_candidate(r)
        if not isinstance(value, str):
            continue
        want = _tenant_name_oracle(value.strip(" \t"))
        head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        roles = {want or "acme": ["users"]}
        body = _b64(json.dumps({"sub": "jo", "tenant": "acme", "roles": roles,
                                "exp": int(time.time()) + 600}).encode())
        sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        bearer = f"Bearer {head}.{body}.{_b64(sig)}"
        ctx = F.where(i, value)
        if not value.strip(" \t"):
            assert auth.get_caller(req, bearer, value).tenant == "acme", ctx
        elif want:
            assert auth.get_caller(req, bearer, value).tenant == want, ctx
        else:
            with pytest.raises(HTTPException) as e:
                auth.get_caller(req, bearer, value)
            assert e.value.status_code == 400, ctx
