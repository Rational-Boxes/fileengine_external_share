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

"""Product bugs found by the 2026-12-30 fuzz pass, pinned STRICTLY.

Each test asserts the CORRECT behaviour and is marked ``xfail(strict=True)``:
it fails today (that is the bug), and the day the product is fixed it passes,
the strict xfail turns that into a failure, and whoever fixed it removes the
marker (and the matching tolerance in test_fuzz_inputs.py). No product code was
changed on this branch. See TESTING_REPORT.md.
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


@pytest.mark.xfail(strict=True, reason=(
    "BUG: clamp_expiry does now + timedelta(days=ttl_days) unguarded; a ttl_days "
    "past ~7e5 (or 2**63) raises OverflowError, which create_link (catching "
    "ValueError only) turns into a 500 instead of the 400 every other bad expiry gets"))
@pytest.mark.parametrize("ttl", [2**63, 10**9, -(10**6)])
def test_huge_ttl_days_is_a_400_not_a_500(create_world, ttl):
    r = _post_create(create_world, {"kind": 0, "recipients": ["a@example.com"], "ttl_days": ttl})
    assert r.status_code == 400, (r.status_code, r.text[:200])


@pytest.mark.xfail(strict=True, reason=(
    "BUG: FastAPI's default 422 handler echoes the offending input; NaN/Infinity "
    "cannot be rendered as JSON and a lone surrogate cannot be encoded as UTF-8, "
    "so the 422 itself raises and the caller gets a 500 — on every route, "
    "including the unauthenticated public door"))
@pytest.mark.parametrize("raw", [
    '{"email": "\\ud800"}',                    # /verify needs `code`: 422 echoing a lone surrogate
    '{"email": "a@example.com", "code": NaN}',  # 422 echoing NaN
])
def test_a_422_echoing_nan_or_a_lone_surrogate_is_not_a_500(cfg, raw):  # noqa: F811
    client = TestClient(create_app(cfg), raise_server_exceptions=False)
    r = client.post(f"/share/v1/public/{uuid.uuid4()}/verify?k=x", content=raw,
                    headers={"Content-Type": "application/json"})
    assert r.status_code in (404, 422), (r.status_code, r.text[:200])


def _tenant_schemas(cfg) -> set[str]:  # noqa: F811
    with db.connect(cfg) as conn, conn.cursor() as cur:
        cur.execute("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'tenant\\_%'")
        return {row[0] for row in cur.fetchall()}


@pytest.mark.xfail(strict=True, reason=(
    "BUG: public._resolve trusts a caller-supplied X-Tenant and calls "
    "connect_for_tenant(..., provision=True), so an UNAUTHENTICATED request with "
    "any X-Tenant creates that tenant's schema and tables (and grows the "
    "in-process _provisioned set) — unbounded DDL driven by anonymous callers"))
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


@pytest.mark.xfail(strict=True, reason=(
    "BUG: create_link validates max_uses (check_max_uses) and max_viewers but not "
    "the other budgets; a negative max_bytes / max_files / max_file_bytes / "
    "max_uses_per_recipient is accepted and minted, giving a link that is born "
    "dead (e.g. uses_consumed < -1 never holds) — the pre-flight exists to refuse those"))
@pytest.mark.parametrize("kind,field", [
    (0, "max_uses_per_recipient"), (0, "max_bytes"), (1, "max_files"), (1, "max_file_bytes"),
    (3, "max_bytes"),
])
def test_negative_budgets_are_refused_before_the_preflight(create_world, kind, field):
    body = {"kind": kind, "recipients": ["a@example.com"], field: -1}
    if kind == 1:
        body["max_uses"] = 5
    r = _post_create(create_world, body)
    assert not create_world.reached, f"{field}=-1 reached the pre-flight (validation accepted it)"
    assert r.status_code == 400 and REACHED not in r.text, (r.status_code, r.text[:200])
