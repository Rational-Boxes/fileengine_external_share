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

"""A creator's roles are the groups they hold IN THE LINK'S TENANT — never a union.

ldap_roles used to search the whole tenant base, so a link in tenant B redeemed
with roles the creator held only in tenant A (core ACLs match role NAMES, and
names repeat across tenants), and `share_external` in A passed the creation gate
in B. Same class as S11. Holding no group in the tenant means NOT A MEMBER: the
creation gate refuses and a redemption denies. A directory failure still denies.
"""
import types

import pytest

from share_service import ldap_roles, preflight, public
from share_service.config import Config

USER_DN = "uid=alice,ou=users,dc=x"


class _Entry:
    def __init__(self, dn, cn):
        self.entry_dn = dn
        self.cn = cn


class _Conn:
    """Answers searches per base, the way a scoped search really behaves; the
    whole-tenant-base search returns the UNION, which is the bug."""

    def __init__(self, cfg, by_tenant):
        self.cfg = cfg
        self.by_tenant = by_tenant
        self.entries = []
        self.bases = []

    def search(self, base, filt, **kw):
        self.bases.append(base)
        if base == self.cfg.ldap_user_base:
            self.entries = [_Entry(USER_DN, "alice")]
            return True
        cns = []
        for tenant, groups in self.by_tenant.items():
            tbase = f"ou={tenant},{self.cfg.ldap_tenant_base}"
            if base == tbase or base == self.cfg.ldap_tenant_base:
                cns.extend(groups)
        self.entries = [_Entry(f"cn={g}", g) for g in cns]
        return True

    def unbind(self):
        pass


GROUPS = {"alpha": ["share_external", "engineering"], "beta": ["users"]}


@pytest.fixture
def cfg():
    return Config()


@pytest.fixture
def directory(cfg, monkeypatch):
    conn = _Conn(cfg, {k: list(v) for k, v in GROUPS.items()})
    monkeypatch.setattr(ldap_roles, "Server", lambda *a, **k: object())
    monkeypatch.setattr(ldap_roles, "Connection", lambda *a, **k: conn)
    return conn


def test_roles_come_only_from_the_requested_tenant(cfg, directory):
    assert ldap_roles.resolve_raw_roles(cfg, "alice", "beta") == ["users"]
    assert ldap_roles.resolve_share_roles(cfg, "alice", "beta") == ["users"]
    assert set(ldap_roles.resolve_raw_roles(cfg, "alice", "alpha")) == {
        "share_external", "engineering"}
    assert f"ou=beta,{cfg.ldap_tenant_base}" in directory.bases
    assert cfg.ldap_tenant_base not in directory.bases       # never the union


def test_share_external_in_one_tenant_does_not_pass_the_gate_in_another(cfg, directory):
    assert ldap_roles.in_share_group(cfg, "alice", "alpha") is True
    assert ldap_roles.in_share_group(cfg, "alice", "beta") is False


def test_open_group_is_per_tenant_too(cfg, directory):
    directory.by_tenant["alpha"].append(cfg.open_ldap_group)
    assert ldap_roles.in_open_group(cfg, "alice", "alpha") is True
    assert ldap_roles.in_open_group(cfg, "alice", "beta") is False


def test_administrators_elsewhere_do_not_pass_the_gate_here(cfg, directory):
    directory.by_tenant["alpha"].append("administrators")
    assert ldap_roles.in_share_group(cfg, "alice", "beta") is False


def test_no_group_in_the_tenant_is_not_a_member(cfg, directory):
    with pytest.raises(ldap_roles.NotAMember):
        ldap_roles.resolve_share_roles(cfg, "alice", "gamma")
    with pytest.raises(ldap_roles.NotAMember):
        ldap_roles.resolve_share_roles(cfg, "alice", "")
    assert ldap_roles.in_share_group(cfg, "alice", "gamma") is False
    # A denial every existing caller already handles as one.
    assert issubclass(ldap_roles.NotAMember, ldap_roles.UnknownUser)


def test_an_administrator_only_member_is_still_a_member_with_no_roles(cfg, directory):
    """Membership is decided before the admin strip: an admin-only creator is
    in the tenant, their links redeem with ordinary (here: no) roles."""
    directory.by_tenant["delta"] = ["administrators"]
    assert ldap_roles.resolve_share_roles(cfg, "alice", "delta") == []
    assert ldap_roles.in_share_group(cfg, "alice", "delta") is True


def test_no_admin_role_is_derived(cfg, directory):
    directory.by_tenant["beta"].append("administrators")
    roles = ldap_roles.resolve_share_roles(cfg, "alice", "beta")
    assert roles == ["users"]
    raw = ldap_roles.resolve_raw_roles(cfg, "alice", "beta")
    assert "tenant_admin" not in raw and "system_admin" not in raw


def test_ldap_down_still_denies(cfg, monkeypatch):
    from ldap3.core.exceptions import LDAPException

    def boom(*a, **k):
        raise LDAPException("unreachable")
    monkeypatch.setattr(ldap_roles, "Server", lambda *a, **k: object())
    monkeypatch.setattr(ldap_roles, "Connection", boom)
    with pytest.raises(ldap_roles.LdapUnavailable):
        ldap_roles.resolve_share_roles(cfg, "alice", "beta")
    with pytest.raises(ldap_roles.LdapUnavailable):
        ldap_roles.in_share_group(cfg, "alice", "beta")


def test_redemption_of_a_beta_link_carries_only_beta_roles(cfg, directory):
    link = types.SimpleNamespace(created_by="alice")
    assert public._live_creator_roles(cfg, link, "beta") == ["users"]


def test_redemption_by_a_creator_with_no_group_in_the_links_tenant_denies(cfg, directory):
    from fastapi import HTTPException
    link = types.SimpleNamespace(created_by="alice")
    with pytest.raises(HTTPException):
        public._live_creator_roles(cfg, link, "gamma")


def test_preflight_uses_the_links_tenant(cfg, directory, monkeypatch):
    seen = {}

    class _Core:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def exists(self, uid):
            return True

        def check_permission(self, uid, perm):
            return True

    def for_creator(config, *, created_by, roles, tenant, source_addr=""):
        seen.update(roles=roles, tenant=tenant)
        return _Core()
    monkeypatch.setattr(preflight.core_client, "for_creator", for_creator)
    assert preflight.check(cfg, created_by="alice", tenant="beta", resource_uid="r").ok
    assert seen == {"roles": ["users"], "tenant": "beta"}
    res = preflight.check(cfg, created_by="alice", tenant="gamma", resource_uid="r")
    assert not res.ok


def test_the_creation_gate_is_asked_about_the_callers_tenant(directory, monkeypatch):
    """`share_external` in alpha must not let alice mint in beta."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from share_service import api
    from share_service.auth import Caller, get_caller
    cfg = Config()
    cfg.enabled = True
    app = FastAPI()
    app.state.config = cfg
    app.include_router(api.router)
    app.dependency_overrides[get_caller] = lambda: Caller(user="alice", tenant="beta",
                                                           roles=["users"])
    r = TestClient(app, raise_server_exceptions=False).post(
        "/share/v1/nodes/00000000-0000-0000-0000-000000000001/links",
        json={"kind": 0, "recipients": ["x@example.com"]})
    assert r.status_code == 403, r.text
    assert "not permitted" in r.text
    assert f"ou=beta,{cfg.ldap_tenant_base}" in directory.bases
