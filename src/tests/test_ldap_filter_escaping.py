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

"""What someone types never becomes LDAP filter syntax.

A sign-in name, a mention query or a reviewer address went into the search
filter as typed, so ``*`` matched anyone and ``)(`` added conditions of the
caller's choosing, evaluated under the service bind. Every value placed in a
filter is now escaped (RFC 4515), and so is a DN used as a ``member`` value.
"""
import importlib
import types

import pytest

HOSTILE = "a*)(uid=*"
ESCAPED = "a\\2a\\29\\28uid=\\2a"


class _Conn:
    """Records every filter; finds nothing."""
    def __init__(self, seen):
        self.seen = seen
        self.entries = []

    def search(self, base, filt, *a, **kw):
        self.seen.append(filt)
        self.entries = []
        return True

    def unbind(self):
        pass


def _cfg():
    return types.SimpleNamespace(
        ldap_uri="ldap://x", ldap_bind_dn="cn=svc", ldap_bind_password="pw",
        ldap_user_base="ou=users,dc=x", ldap_service_base="", ldap_tenant_base="ou=tenants,dc=x",
        tenant="default", agent_user="", service_principals="", ldap_domain="dc=x")


def _patch(monkeypatch, mod):
    seen = []
    monkeypatch.setattr(mod, "Server", lambda *a, **k: object())
    monkeypatch.setattr(mod, "Connection", lambda *a, **k: _Conn(seen))
    return seen


def _assert_escaped(seen):
    assert seen, "no search was made"
    for f in seen:
        assert "(uid=*)" not in f and ")(uid=*" not in f, f
        assert ESCAPED in f, f


def test_escape_filter_value():
    ta = importlib.import_module("share_service.tenant_access")
    assert ta.escape_filter_value("a*(b)\\\x00") == "a\\2a\\28b\\29\\5c\\00"
    assert ta.escape_filter_value("uid=carl,ou=users,dc=x") == "uid=carl,ou=users,dc=x"


def test_a_member_dn_is_a_filter_value():
    ta = importlib.import_module("share_service.tenant_access")
    seen = []
    ta.roles_in_tenant(_Conn(seen), _cfg(), "uid=a\\2Cb*,ou=users,dc=x", "default")
    assert seen == ["(&(objectClass=groupOfNames)(member=uid=a\\5c2Cb\\2a,ou=users,dc=x))"]


def test_the_sign_in_name_is_escaped(monkeypatch):
    mod = importlib.import_module("share_service.ldap_roles")
    seen = _patch(monkeypatch, mod)
    try:
        mod._resolve_against("ldap://x", _cfg(), HOSTILE, "default")
    except Exception:
        pass          # not found: whatever the module reports, it must not match
    _assert_escaped(seen)
