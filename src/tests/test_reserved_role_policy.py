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

"""Reserved role names confer nothing when they come from a TENANT's directory.

PLAN_security_and_function_gaps.md S1 / S12. A tenant administrator could create
an LDAP group called ``system_admin`` under their own tenant and join it; every
door copied the name through and the core honoured it as break-glass. And this
module itself turned every ``administrators`` member into ``system_admin``.

This file is copied verbatim into every service that carries tenant_access.py;
only the import line below differs.
"""
import types

import pytest

from share_service import tenant_access  # POLICY-IMPORT


class _Entry:
    def __init__(self, cn):
        self.cn = cn


class _Conn:
    def __init__(self, groups):
        self.groups = groups
        self.entries = []

    def search(self, base, filt, **kw):
        self.entries = [_Entry(cn) for cn in self.groups.get(base, [])]
        return True


def _cfg():
    return types.SimpleNamespace(ldap_tenant_base="ou=tenants,dc=x")


def _roles(*cns):
    conn = _Conn({"ou=alpha,ou=tenants,dc=x": list(cns)})
    return tenant_access.roles_in_tenant(conn, _cfg(), "uid=alice", "alpha")


@pytest.mark.parametrize("name", [
    "system_admin", "System_Admin", "SYSTEM_ADMIN", " system_admin ", "system_admin\t",
    "system_owner", "system_observer", "system_",
    "tenant_admin", "Tenant_Admin", "erasure_admin", "accountability_reader",
])
def test_reserved_names(name):
    assert tenant_access.is_reserved_role_name(name)


@pytest.mark.parametrize("name", [
    "administrators", "erasure_admins", "engineering", "file_services",
    "extraction_editors", "share_external", "systematic", "system admin",
    "my_system_admin", "", None,
])
def test_ordinary_names(name):
    assert not tenant_access.is_reserved_role_name(name)


def test_normalisation_collapses_case_and_whitespace():
    assert tenant_access.normalise_role_name("  System__Admin ") == "system__admin"
    assert tenant_access.normalise_role_name("Erasure   Admin") == "erasure admin"
    assert tenant_access.normalise_role_name(None) == ""


def test_strip_keeps_order_and_drops_only_reserved():
    assert tenant_access.strip_reserved_roles(
        ["engineering", "system_admin", "administrators", "Tenant_Admin", "users"]
    ) == ["engineering", "administrators", "users"]


def test_a_tenant_group_named_system_admin_confers_nothing():
    roles = _roles("users", "system_admin", "System_Owner")
    assert roles == ["users"]


def test_a_tenant_group_named_like_a_core_role_confers_nothing():
    roles = _roles("users", "tenant_admin", "erasure_admin", "accountability_reader")
    assert roles == ["users"]


def test_administrators_maps_to_tenant_admin_never_system_admin():
    roles = _roles("administrators")
    assert "tenant_admin" in roles
    assert "system_admin" not in roles
    assert "administrators" in roles


def test_administrators_mapping_is_not_doubled():
    assert _roles("administrators").count("tenant_admin") == 1


def test_bridge_token_roles_are_stripped_too():
    claims = {"sub": "alice", "roles": {"alpha": ["users", "system_admin", "tenant_admin"]}}
    assert tenant_access.scope_claims_to_tenant(claims, "alpha") == ("alice", ["users"])


def test_stripping_never_turns_membership_into_non_membership():
    """A token whose only role in the tenant is reserved still proves the
    bridge saw a group there; it just confers no rights."""
    claims = {"sub": "alice", "roles": {"alpha": ["system_admin"]}}
    assert tenant_access.scope_claims_to_tenant(claims, "alpha") == ("alice", [])
