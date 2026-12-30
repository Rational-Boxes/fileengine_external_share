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

"""Product bugs found by the 2026-12-30 fuzz pass, now regression tests.

Each was pinned as a strict xfail and is fixed on fix/hardening-findings (see
TESTING_REPORT.md, "Resolved"):

* a huge ttl_days overflowed datetime -> 500 (now the 400 of any bad expiry);
* a 422 echoing NaN / a lone surrogate could not be rendered -> 500 (app-level
  validation handler drops the echoed input);
* an anonymous X-Tenant provisioned a schema (public door opens existing
  tenants only);
* negative (or out-of-column-range) budgets were minted (now refused).
"""
from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from share_service import db
from share_service.app import create_app

from .test_fuzz_inputs import REACHED, cfg, create_world, door  # noqa: F401  (fixtures)


def _post_create(w, body):
    return w.client.post(f"/share/v1/nodes/{uuid.uuid4()}/links", content=json.dumps(body),
                         headers={**w.auth, "Content-Type": "application/json"})


@pytest.mark.parametrize("ttl", [2**63, 10**9, -(10**6)])
def test_huge_ttl_days_is_a_400_not_a_500(create_world, ttl):
    r = _post_create(create_world, {"kind": 0, "recipients": ["a@example.com"], "ttl_days": ttl})
    assert r.status_code == 400, (r.status_code, r.text[:200])


@pytest.mark.parametrize("raw", [
    '{"email": "\\ud800"}',                    # /verify needs `code`: 422 echoing a lone surrogate
    '{"email": "a@example.com", "code": NaN}',  # 422 echoing NaN
    '{"email": "a@example.com", "code": Infinity}',
    '{"\\udfff": 1}',                          # a lone surrogate in the loc (a key)
    '{"email": "a@example.com", "code": ' + '[' * 400 + ']' * 400 + '}',  # deep input echoed
])
def test_a_422_echoing_nan_or_a_lone_surrogate_is_not_a_500(cfg, raw):  # noqa: F811
    client = TestClient(create_app(cfg), raise_server_exceptions=False)
    r = client.post(f"/share/v1/public/{uuid.uuid4()}/verify?k=x", content=raw,
                    headers={"Content-Type": "application/json"})
    assert r.status_code in (404, 422), (r.status_code, r.text[:200])
    if r.status_code == 422:
        assert all("input" not in e for e in r.json()["detail"]), r.text[:200]


def _tenant_schemas(cfg) -> set[str]:  # noqa: F811
    with db.connect(cfg) as conn, conn.cursor() as cur:
        cur.execute("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'tenant\\_%'")
        return {row[0] for row in cur.fetchall()}


def test_an_anonymous_x_tenant_does_not_provision_a_schema(cfg, door):  # noqa: F811
    tenant = f"fuzzprobe{uuid.uuid4().hex[:10]}"
    before = _tenant_schemas(cfg)
    try:
        r = door.client.get(f"/share/v1/public/{uuid.uuid4()}?k=x", headers={"X-Tenant": tenant})
        assert r.status_code == 404              # the uniform answer (this part holds)
        assert _tenant_schemas(cfg) - before == set(), "an anonymous request created a schema"
    finally:
        with db.connect(cfg) as conn, conn.cursor() as cur:
            cur.execute(f'DROP SCHEMA IF EXISTS "tenant_{tenant}" CASCADE')
            conn.commit()
        db._provisioned.discard(tenant)


@pytest.mark.parametrize("value", [-1, 2**63])   # born dead / past the BIGINT column
@pytest.mark.parametrize("kind,field", [
    (0, "max_uses_per_recipient"), (0, "max_bytes"), (1, "max_files"), (1, "max_file_bytes"),
    (3, "max_bytes"),
])
def test_negative_budgets_are_refused_before_the_preflight(create_world, kind, field, value):
    body = {"kind": kind, "recipients": ["a@example.com"], field: value}
    if kind == 1:
        body["max_uses"] = 5
    r = _post_create(create_world, body)
    assert not create_world.reached, f"{field}={value} reached the pre-flight (validation accepted it)"
    assert r.status_code == 400 and REACHED not in r.text, (r.status_code, r.text[:200])
