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

"""S5 auto_disable: a bridge JWT issued before the user's suspension epoch in
the tenant it acts in is refused (401 session revoked), not honoured until exp."""
import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi import HTTPException

import share_service.token_revocation as tr
from share_service import auth

SECRET = "s3cret"
NOW = int(time.time())


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mint(claims):
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def session(iat, sub="Alice", tenants=("acme", "other"), **extra):
    claims = {"sub": sub, "exp": NOW + 600, "jti": "j-" + str(iat),
              "roles": {t: ["users"] for t in tenants}, **extra}
    if iat is not None:
        claims["iat"] = iat
    return "Bearer " + mint(claims)


def request():
    cfg = type("C", (), {"jwt_secret": SECRET})()
    app = type("A", (), {"state": type("S", (), {"config": cfg})()})()
    return type("R", (), {"app": app, "headers": {}, "client": None})()


@pytest.fixture
def epochs(monkeypatch):
    store = {}
    checker = tr.RevocationChecker(
        cache_ttl=0,
        lookup=lambda jti: False,
        epoch_lookup=lambda key: store.get(key, tr.NO_EPOCH),
    )
    monkeypatch.setattr(tr, "_default", checker)
    yield store
    tr.reset_default()


def refused(authz, tenant):
    with pytest.raises(HTTPException) as e:
        auth.get_caller(request(), authz, tenant)
    return e.value


def test_token_issued_before_the_epoch_is_401_session_revoked(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    e = refused(session(NOW - 100), "acme")
    assert e.status_code == 401 and e.detail == "session revoked"


def test_token_issued_after_the_epoch_is_allowed(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert auth.get_caller(request(), session(NOW - 5), "acme").user == "Alice"


def test_token_without_iat_is_refused_when_the_epoch_exists(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert refused(session(None), "acme").status_code == 401


def test_another_tenant_is_unaffected(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert auth.get_caller(request(), session(NOW - 100), "other").tenant == "other"


def test_the_active_tenant_defaults_to_the_token_claim(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert refused(session(NOW - 100, tenant="acme"), None).status_code == 401
