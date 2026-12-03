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

"""Reopening a share: reveal (sealed links) and reissue (any live link).

Live: the dev core, LDAP, Postgres and Redis, like test_live_link_lifecycle,
whose fixtures these reuse.
"""
from __future__ import annotations

import os

import pytest

from share_service import db, links, reissue_tool

from .test_live_link_lifecycle import (TENANT, USER, _token, auth, cfg,  # noqa: F401
                                       client, root_dir)

pytestmark = pytest.mark.live


@pytest.fixture
def sealed_cfg(cfg):  # noqa: F811
    if cfg.link_seal_key is None:
        cfg.link_seal_key = os.urandom(32)
    return cfg


def _mint(client, auth, root_dir):  # noqa: F811
    r = client.post(f"/share/v1/nodes/{root_dir}/links",
                    json={"kind": 2, "recipients": ["reveal@example.com"], "max_uses": 3},
                    headers=auth)
    assert r.status_code == 201, r.text
    return r.json()


def _secret(url: str) -> str:
    return url.rsplit("/s/", 1)[1].split(".", 1)[1]


def _hash_only(cfg, link_uid):  # noqa: F811
    """Make a row look minted before sealing existed."""
    conn = db.connect_for_tenant(cfg, TENANT)
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE share_links SET secret_sealed = NULL WHERE link_uid = %s",
                        (link_uid,))
        conn.commit()
    finally:
        conn.close()


def test_reveal_returns_the_same_url(sealed_cfg, client, auth, root_dir):  # noqa: F811
    created = _mint(client, auth, root_dir)
    assert created["revealable"] is True and created["secret_shown_once"] is False
    r = client.post(f"/share/v1/links/{created['link_uid']}/reveal", headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["url"] == created["url"]
    # The ordinary read route stays secret-free.
    g = client.get(f"/share/v1/links/{created['link_uid']}", headers=auth).json()
    assert _secret(created["url"]) not in str(g)


def test_only_the_creator_may_reveal_or_reissue(sealed_cfg, client, auth, root_dir):  # noqa: F811
    created = _mint(client, auth, root_dir)
    uid = created["link_uid"]
    other = {"Authorization": f"Bearer {_token(sealed_cfg, user='someone-else@example.com', roles=['users'])}",
             "X-Tenant": TENANT}
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=other).status_code == 404
    assert client.post(f"/share/v1/links/{uid}/reissue", headers=other).status_code == 404
    # Not even a tenant admin: the console may end a link, never hand it out.
    admin = {"Authorization": f"Bearer {_token(sealed_cfg, user='admin-else@example.com', roles=['users', 'tenant_admin'])}",
             "X-Tenant": TENANT}
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=admin).status_code == 404


def test_hash_only_link_is_not_recoverable_until_reissued(sealed_cfg, client, auth, root_dir):  # noqa: F811
    created = _mint(client, auth, root_dir)
    uid = created["link_uid"]
    _hash_only(sealed_cfg, uid)
    r = client.post(f"/share/v1/links/{uid}/reveal", headers=auth)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "not_recoverable"

    r = client.post(f"/share/v1/links/{uid}/reissue", headers=auth)
    assert r.status_code == 200, r.text
    new_url = r.json()["url"]
    assert new_url != created["url"] and r.json()["reissued"] is True

    # The old secret no longer matches; the new one does; reveal now works.
    conn = db.connect_for_tenant(sealed_cfg, TENANT)
    try:
        _, stored = links.sealed_secret(conn, uid)
    finally:
        conn.close()
    assert not links.secret_matches(_secret(created["url"]), stored)
    assert links.secret_matches(_secret(new_url), stored)
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=auth).json()["url"] == new_url


def test_dead_link_is_refused(sealed_cfg, client, auth, root_dir):  # noqa: F811
    uid = _mint(client, auth, root_dir)["link_uid"]
    client.delete(f"/share/v1/links/{uid}", headers=auth)
    for op in ("reveal", "reissue"):
        r = client.post(f"/share/v1/links/{uid}/{op}", headers=auth)
        assert r.status_code == 409 and r.json()["detail"]["error"] == "link_dead", op


def test_reissue_does_not_stand_without_its_audit_record(sealed_cfg, client, auth, root_dir, monkeypatch):  # noqa: F811
    from share_service import audit
    created = _mint(client, auth, root_dir)
    uid = created["link_uid"]

    class _Down:
        def emit_or_raise(self, **_):
            raise audit.AuditUnavailable("down")
    monkeypatch.setattr(audit, "get_emitter", lambda _cfg: _Down())
    assert client.post(f"/share/v1/links/{uid}/reissue", headers=auth).status_code == 503
    monkeypatch.undo()
    # Rolled back: the original URL still reveals (and still works).
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=auth).json()["url"] == created["url"]


def test_reissue_tool_lists_then_seals_hash_only_links(sealed_cfg, client, auth, root_dir,  # noqa: F811
                                                      monkeypatch, capsys):
    uid = _mint(client, auth, root_dir)["link_uid"]
    _hash_only(sealed_cfg, uid)
    monkeypatch.setattr(reissue_tool, "get_config", lambda: sealed_cfg)

    assert reissue_tool.main(["--tenant", TENANT, "--creator", USER, "--link", uid]) == 0
    out = capsys.readouterr().out
    assert uid in out and "1 hash-only" in out
    # Listing changed nothing.
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=auth).status_code == 409

    assert reissue_tool.main(["--tenant", TENANT, "--creator", USER, "--link", uid, "--apply"]) == 0
    out = capsys.readouterr().out
    assert "reissued 1/1" in out and "/s/" not in out      # never prints a URL
    assert client.post(f"/share/v1/links/{uid}/reveal", headers=auth).status_code == 200
