"""Decision 1 (2026-12-30): a tenant name taken from a request is only a tenant
if it FULLY matches ``[a-z0-9_]+`` (the console's tenant-id rule, as
webdav_bridge's ``extractTenantFromHostname`` applies it). A case variant is
lower-cased first; anything else fails closed and is never passed through.

This service's fail-closed answers, each the one its door already gave an
unusable tenant: the owner API and the internal API answer 400 to an unusable
``X-Tenant``; the public door answers its uniform 404 (audited
``unknown_tenant`` under the default tenant). ``schema_name`` refuses a
non-tenant name instead of sanitising it, which also ends the ``Acme-1`` /
``acme_1`` schema collision. Offline: no Postgres, LDAP, core or Redis.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import types
import uuid

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from share_service import auth, db, internal, media_door, public, token_revocation
from share_service.app import create_app
from share_service.config import Config
from share_service.media_events import MediaEventConsumer
from share_service.schema import schema_name
from share_service.tenant_access import valid_tenant_name

BAD = ["acme\n", "acme,ou=x", "ac me", "a-b", "a.b", "a=b", "a+b", "a\\b", "a\x00b",
       "*", "é", "日本", "Kcme",        # KELVIN SIGN lower()s to ASCII 'k'
       "İ", "аcme", "acme ", "Acme-1", "../x", "x" * 300 + "-"]
WRONG_TYPES = [None, 1, b"acme", ["acme"]]


@pytest.mark.parametrize("value", BAD + WRONG_TYPES + [""])
def test_a_value_that_is_not_a_tenant_name_is_refused(value):
    assert valid_tenant_name(value) == ""


@pytest.mark.parametrize("value,expected", [
    ("acme", "acme"), ("ACME", "acme"), ("AcMe_2", "acme_2"), ("default", "default"),
    ("0", "0"), ("_", "_")])
def test_a_tenant_name_is_accepted_lower_cased(value, expected):
    assert valid_tenant_name(value) == expected


# --- schema names ---------------------------------------------------------------

@pytest.mark.parametrize("value", BAD)
def test_schema_name_refuses_what_is_not_a_tenant_name(value):
    with pytest.raises(ValueError):
        schema_name(value)


def test_schema_name_no_longer_collides_distinct_tenants():
    assert schema_name("acme_1") == "tenant_acme_1"
    with pytest.raises(ValueError):
        schema_name("Acme-1")           # used to be tenant_acme_1 as well


def test_schema_name_lower_cases_and_keeps_the_empty_default():
    assert schema_name("ACME") == "tenant_acme"
    assert schema_name("") == "tenant_default"
    assert schema_name(None) == "tenant_default"


def test_connect_for_tenant_refuses_before_opening_a_connection(monkeypatch):
    opened = []
    monkeypatch.setattr(db.psycopg, "connect", lambda *a, **k: opened.append(a))
    with pytest.raises(ValueError):
        db.connect_for_tenant(Config(), "a-b", provision=True)
    assert opened == []


# --- the owner API (auth.get_caller) -------------------------------------------

SECRET = "tenant-rule-test-secret"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _token(claims: dict) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"exp": int(time.time()) + 600, **claims}).encode())
    sig = hmac.new(SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


def _request():
    cfg = types.SimpleNamespace(jwt_secret=SECRET)
    return types.SimpleNamespace(app=types.SimpleNamespace(state=types.SimpleNamespace(config=cfg)),
                                 headers={}, client=None)


@pytest.fixture
def revocation_open(monkeypatch):
    seen = []
    monkeypatch.setattr(token_revocation, "permits", lambda jti: True)
    monkeypatch.setattr(token_revocation, "permits_user", lambda *a: seen.append(a) or True)
    return seen


@pytest.mark.parametrize("explicit", ["acme,ou=evil", "a-b", "acme\n", "a b", "Kcme", "é"])
def test_get_caller_answers_400_to_an_unusable_x_tenant(revocation_open, explicit):
    tok = _token({"sub": "jo", "tenant": "acme", "roles": {"acme": ["users"]}})
    with pytest.raises(HTTPException) as e:
        auth.get_caller(_request(), f"Bearer {tok}", explicit)
    assert e.value.status_code == 400 and e.value.detail == "invalid X-Tenant"
    assert revocation_open == []        # refused before it reached any lookup


def test_get_caller_refuses_an_unusable_x_tenant_even_without_a_token():
    with pytest.raises(HTTPException) as e:
        auth.get_caller(_request(), None, "a,b")
    assert e.value.status_code == 400


def test_get_caller_lower_cases_a_case_variant(revocation_open):
    tok = _token({"sub": "jo", "tenant": "beta", "roles": {"acme": ["users"]}})
    caller = auth.get_caller(_request(), f"Bearer {tok}", "ACME")
    assert caller.tenant == "acme" and caller.roles == ["users"]
    assert revocation_open[0][0] == "acme"


def test_get_caller_without_x_tenant_uses_the_tokens_tenant(revocation_open):
    tok = _token({"sub": "jo", "tenant": "acme", "roles": {"acme": ["users"]}})
    assert auth.get_caller(_request(), f"Bearer {tok}", None).tenant == "acme"


def test_a_token_whose_own_tenant_is_not_a_tenant_name_is_refused(revocation_open):
    tok = _token({"sub": "jo", "tenant": "a-b", "roles": {"a-b": ["users"]}})
    with pytest.raises(HTTPException) as e:
        auth.get_caller(_request(), f"Bearer {tok}", None)
    assert e.value.status_code == 403


# --- the internal API ---------------------------------------------------------

def _internal_client(monkeypatch):
    cfg = Config()
    cfg.media_internal_secret = "s3cret"
    seen = []

    class _Conn:
        def close(self):
            pass
    monkeypatch.setattr(internal.db, "connect_for_tenant",
                        lambda c, t, **k: seen.append(t) or _Conn())
    monkeypatch.setattr(internal.links, "live_media_links", lambda conn, uid: [])
    return TestClient(create_app(cfg), raise_server_exceptions=False), seen


@pytest.mark.parametrize("explicit", ["a-b", "acme,ou=x", "Kcme"])
def test_the_internal_api_answers_400_to_an_unusable_x_tenant(monkeypatch, explicit):
    client, seen = _internal_client(monkeypatch)
    r = client.get("/share/v1/internal/media-refs/f1",
                   headers={"X-Internal-Auth": "s3cret", "X-Tenant": explicit.encode("utf-8")})
    assert r.status_code == 400, r.text
    assert seen == []


def test_the_internal_api_lower_cases_a_case_variant(monkeypatch):
    client, seen = _internal_client(monkeypatch)
    r = client.get("/share/v1/internal/media-refs/f1",
                   headers={"X-Internal-Auth": "s3cret", "X-Tenant": "ACME"})
    assert r.status_code == 200, r.text
    assert seen == ["acme"]


# --- the public door ----------------------------------------------------------

def _public_client(monkeypatch):
    cfg = Config()
    cfg.enabled = True
    seen, denied = [], []
    monkeypatch.setattr(public, "get_emitter", lambda c: types.SimpleNamespace(
        available=True, emit=lambda **k: True, emit_or_raise=lambda **k: None))
    monkeypatch.setattr(public, "_audit_denied",
                        lambda c, **kw: denied.append((kw["reason"], kw["tenant"])))

    def connect(c, t, **k):
        seen.append(t)
        raise db.TenantNotProvisioned(t)
    monkeypatch.setattr(public.db, "connect_for_tenant", connect)
    return TestClient(create_app(cfg), raise_server_exceptions=False), seen, denied, cfg


@pytest.mark.parametrize("explicit", ["a-b", "acme,ou=x", "acme\n".replace("\n", "%0a"), "a b"])
def test_the_public_door_gives_its_uniform_404_to_an_unusable_x_tenant(monkeypatch, explicit):
    client, seen, denied, cfg = _public_client(monkeypatch)
    r = client.get(f"/share/v1/public/{uuid.uuid4()}?k=x", headers={"X-Tenant": explicit})
    assert r.status_code == 404
    assert seen == []                    # never reached a schema, not even to look
    assert denied == [("unknown_tenant", cfg.default_tenant)]


def test_the_public_door_lower_cases_a_case_variant(monkeypatch):
    client, seen, denied, _ = _public_client(monkeypatch)
    r = client.get(f"/share/v1/public/{uuid.uuid4()}?k=x", headers={"X-Tenant": "ACME"})
    assert r.status_code == 404 and seen == ["acme"]


def test_the_media_door_denies_a_directory_tenant_that_is_not_a_tenant_name(monkeypatch):
    class _Conn:
        def close(self):
            pass
    monkeypatch.setattr(media_door.db, "connect_for_tenant", lambda c, t, **k: _Conn())
    monkeypatch.setattr(media_door.links, "tenant_for_link", lambda conn, uid: "a-b")
    with pytest.raises(HTTPException) as e:
        media_door._tenant_for(Config(), "L1")
    assert e.value.status_code == 404
    monkeypatch.setattr(media_door.links, "tenant_for_link", lambda conn, uid: "Acme")
    assert media_door._tenant_for(Config(), "L1") == "acme"


# --- core events ----------------------------------------------------------------

@pytest.mark.parametrize("tenant", ["a-b", "x,y", "Kcme", 7, ["acme"]])
def test_a_media_event_for_an_unusable_tenant_is_done_not_retried(tenant):
    bumped = []
    c = MediaEventConsumer(Config(), redis=object(),
                           connect=lambda *a, **k: pytest.fail("reached a schema"),
                           republish=lambda *a, **k: pytest.fail("republished"))
    import share_service.media_meter as mm
    orig = mm.get_meter
    mm.get_meter = lambda cfg: types.SimpleNamespace(bump_acl_epoch=bumped.append)
    try:
        assert c.handle({"type": "file.updated", "tenant": tenant, "file_uid": "f"}) is True
        assert c.handle({"type": "acl.changed", "tenant": tenant}) is True
    finally:
        mm.get_meter = orig
    assert bumped == []
