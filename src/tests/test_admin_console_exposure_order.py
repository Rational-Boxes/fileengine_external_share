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

"""The oversight console ranks by EXPOSURE first (PLAN_security_and_function_gaps.md S10).

`list_for_tenant` ordered by resource depth, then recipient count. A video link
open to "anyone with the link" has no recipients at all, so it sank to the
bottom of the "what is reachable from outside" list — the opposite of its risk.
Now: open media links, then claimed ("anyone with an email") media links, then
everything else in the existing order.

The ordering test needs Postgres (no core, no LDAP) and skips without it; the
SQL-shape test does not.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from share_service import db, links
from share_service.config import Config
from share_service.schema import (ACCESS_CLAIMED, ACCESS_OPEN, ACCESS_VERIFIED,
                                  KIND_FILE_DOWNLOAD, KIND_MEDIA)

TENANT = "default"


class _RecordingConn:
    """Captures the SQL list_for_tenant runs; returns no rows."""

    def __init__(self):
        self.sql = ""

    def cursor(self):
        conn = self

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=()):
                conn.sql = sql

            def fetchall(self):
                return []
        return _Cur()


def test_exposure_is_the_first_sort_key():
    rec = _RecordingConn()
    links.list_for_tenant(rec)
    order_by = " ".join(rec.sql.split("ORDER BY", 1)[1].split())
    # The exposure tier leads, and depth (the old first key) follows it.
    assert order_by.startswith("CASE WHEN l.kind = 3 AND l.access_mode = 'open' THEN 0 "
                               "WHEN l.kind = 3 AND l.access_mode = 'claimed' THEN 1 "
                               "ELSE 2 END ASC, COALESCE(l.resource_depth, 9999) ASC"), order_by


@pytest.fixture
def conn():
    cfg = Config()
    try:
        c = db.connect_for_tenant(cfg, TENANT, provision=True)
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"share_service Postgres not reachable: {e}")
    c.commit()
    yield c
    c.close()


def _mint(conn, creator, *, kind, depth, recipients, access_mode=ACCESS_VERIFIED):
    link, _ = links.create(conn, kind=kind, resource_uid=str(uuid.uuid4()), created_by=creator,
                           expires_at=datetime.now(timezone.utc) + timedelta(days=7),
                           recipients=recipients, tenant=TENANT,
                           resource_depth=depth, access_mode=access_mode)
    conn.commit()
    return link.link_uid


def test_open_then_claimed_video_links_rank_above_everything_else(conn):
    creator = f"exposure-{uuid.uuid4().hex[:10]}@example.com"
    # Shallow and widely shared: first under the old order.
    file_root = _mint(conn, creator, kind=KIND_FILE_DOWNLOAD, depth=1,
                      recipients=["a@example.com", "b@example.com", "c@example.com"])
    verified = _mint(conn, creator, kind=KIND_MEDIA, depth=2, recipients=["v@example.com"])
    # Deep and recipient-less: last under the old order.
    claimed = _mint(conn, creator, kind=KIND_MEDIA, depth=5, recipients=[],
                    access_mode=ACCESS_CLAIMED)
    opened = _mint(conn, creator, kind=KIND_MEDIA, depth=7, recipients=[],
                   access_mode=ACCESS_OPEN)
    got = [r["link"].link_uid for r in links.list_for_tenant(conn, creator=creator)]
    assert got == [opened, claimed, file_root, verified]
