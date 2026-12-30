"""The tenant-membership invariant, in one place.

Membership in a tenant **is** holding at least one LDAP group beneath that
tenant's ``ou``. There is no separate membership record to consult. Two rules
follow, and both halves matter:

  * **No groups in tenant T => no access to T**, whatever the credential type.
  * **Roles are the ``cn``s of the groups held IN T** — never a union across
    tenants.

Dropping the second rule is what made the first one meaningless. The role
search used to run against the whole tenant base and the caller then stamped
the requested tenant onto the result (``replace(identity, tenant=tenant)``), so
a member of tenant A's ``administrators`` group authenticated as an
administrator of tenant B simply by sending ``X-Tenant: B``. The equivalent on
the token path was resolving ``roles[tenant]`` to ``[]`` instead of refusing:
an authenticated caller in a tenant they do not belong to, which the core then
served under read-by-default.

The canonical implementation of this rule is the bridge's
``getRolesByTenant`` / ``tokenTenantMember`` pair (``http_bridge``); this module
is its Python counterpart, and is copied verbatim into each service that
accepts a credential.

**Service principals** are the one deliberate exception. They are
infrastructure identities (``FILEENGINE_SERVICE_PRINCIPALS``, defaulting to the
service's own configured agent), so the *admission* test cannot apply to them:
they may act in a tenant they hold no group in. It stops there. They still get
exactly the roles they hold IN that tenant — no more, and never a union across
tenants.

Blanking their roles instead was wrong, and broke production: the workers reach
the core as this principal, and the directory-wide search had been quietly
handing them ``system_admin``. Stripping every role turned that into
``PermissionDenied`` on operations they legitimately perform. The escalation to
remove was the CROSS-TENANT one; a service account that really is in a tenant's
group still holds it.
"""
from __future__ import annotations

import logging
import re
from typing import Optional

try:                                    # ldap3 is absent in some unit-test envs
    from ldap3 import SUBTREE
    from ldap3.core.exceptions import LDAPException
except Exception:                       # pragma: no cover - exercised by import
    SUBTREE = "SUBTREE"

    class LDAPException(Exception):
        pass


def escape_filter_value(value) -> str:
    """RFC 4515: a value placed in a search filter, with its specials escaped,
    so a name can never add a condition or a wildcard to the filter. (Local
    rather than ldap3's, which this module may run without.)"""
    out = []
    for ch in str(value):
        out.append("\\%02x" % ord(ch) if ch in "\\*()\x00" else ch)
    return "".join(out)

log = logging.getLogger(__name__)


# --- tenant names taken from a request ------------------------------------------
#
# A tenant name that arrives on a request -- a Host label (after the
# ``<tenant>-<interface>`` hyphen split), an ``X-Tenant`` header, a tenant query
# or body field -- names a tenant only if it FULLY matches ``[a-z0-9_]+``: the
# console's tenant-id rule (admin_master_control ``TENANT_ID``), as
# webdav_bridge's ``extractTenantFromHostname`` applies it. The name goes into an
# LDAP DN, a schema name and the core, so anything else fails closed at the door
# and is never passed through. A value that is only a case variant is
# lower-cased first. ASCII only: ``str.lower`` folds some non-ASCII letters onto
# ASCII ones (KELVIN SIGN U+212A becomes ``k``), which would turn a different
# string into a valid tenant. ``fullmatch``, never ``match``: ``$`` also matches
# just before a trailing newline.
TENANT_NAME = re.compile(r"[a-z0-9_]+")


def valid_tenant_name(value) -> str:
    """``value`` lower-cased if it is a usable tenant name, else ``""``.

    ``""`` means "no usable tenant"; each door keeps its own fail-closed answer
    for it (no tenant / the default for a Host label, a 4xx for an explicit
    header). None may fall back to the raw value."""
    if not isinstance(value, str) or not value.isascii():
        return ""
    name = value.lower()
    return name if TENANT_NAME.fullmatch(name) else ""


# --- reserved role names ------------------------------------------------------
#
# Names only the deployment (``ou=system``) or the core itself may confer. A
# group with one of these names under a TENANT's ou confers NOTHING: a tenant
# administrator can create and join groups in their own tenant, so honouring
# such a name would let them make themselves break-glass (``system_admin``
# bypasses every ACL and the erasure gate in the core) — which is exactly what
# happened (PLAN_security_and_function_gaps.md S1, verified on dev 2026-11-29).
#
# ``tenant_admin`` and ``erasure_admin`` are DERIVED by the doors from the
# ``administrators`` / ``erasure_admins`` groups; a group literally carrying the
# derived name is a forgery. ``accountability_reader`` is asserted only by the
# audit service on its own service identity.
#
# Mirrors ``tenant_roles::isReservedDirectoryRole`` in the bridge's
# include/tenant_role_policy.h. Names compare as LDAP compares a cn
# (caseIgnoreMatch): case-folded, surrounding whitespace dropped, inner runs of
# whitespace collapsed.
RESERVED_ROLE_PREFIX = "system_"
CORE_ONLY_ROLES = frozenset({"tenant_admin", "erasure_admin", "accountability_reader"})


def normalise_role_name(name) -> str:
    """A role name as LDAP would compare it."""
    return " ".join(str(name or "").split()).casefold()


def is_reserved_role_name(name) -> bool:
    """Whether ``name`` is one a tenant's directory may never confer."""
    n = normalise_role_name(name)
    return bool(n) and (n.startswith(RESERVED_ROLE_PREFIX) or n in CORE_ONLY_ROLES)


def strip_reserved_roles(roles) -> list[str]:
    """``roles`` without the reserved names, order kept."""
    return [r for r in (roles or []) if not is_reserved_role_name(r)]


def tenant_role_base(cfg, tenant: str) -> str:
    """Where this tenant's groups live: ``ou=<tenant>,<tenant_base>``.

    Roles are per tenant and their CNs REPEAT across tenants — `administrators`,
    `engineering` and `accounting` all exist under more than one `ou=` on the
    deployment. Searching the whole tenant base therefore returns a union: a
    user who is `administrators` in one tenant looked like an administrator in
    every tenant. Scoping the base is what makes the answer mean "in THIS
    tenant".
    """
    return f"ou={tenant},{cfg.ldap_tenant_base}"


def roles_in_tenant(svc, cfg, user_dn: str, tenant: str) -> list[str]:
    """The user's group ``cn``s within ``tenant``. **Empty means NOT A MEMBER.**

    That emptiness is the membership test — there is no separate record. Fails
    closed: a search error yields no roles, i.e. no access.
    """
    if not tenant:
        return []
    roles: list[str] = []
    try:
        svc.search(tenant_role_base(cfg, tenant),
                   f"(&(objectClass=groupOfNames)(member={escape_filter_value(user_dn)}))",
                   search_scope=SUBTREE, attributes=["cn"])
    except LDAPException:
        log.warning("tenant_access: role lookup failed for %s in %s",
                    user_dn, tenant, exc_info=True)
        return []
    for entry in svc.entries:
        cn = str(entry.cn)
        if cn and cn not in roles and not is_reserved_role_name(cn):
            roles.append(cn)
    # A tenant's administrators are TENANT admins in the core, never
    # break-glass. (This used to append ``system_admin``, which made every
    # tenant admin signing in to a Python door able to erase without
    # ``erasure_admins`` — S12.)
    if "administrators" in roles and "tenant_admin" not in roles:
        roles.append("tenant_admin")
    return roles


def service_principals(cfg) -> set[str]:
    """Identities exempt from the membership rule, lowercased.

    Configured explicitly so the exemption is auditable. Defaults to the
    service's own agent account, which is how it reaches its peers.
    """
    raw = getattr(cfg, "service_principals", "") or ""
    names = {p.strip().lower() for p in raw.split(",") if p.strip()}
    agent = (getattr(cfg, "agent_user", "") or "").strip().lower()
    if agent:
        names.add(agent)
    return names


def is_service_principal(cfg, username: str) -> bool:
    """Whether ``username`` is an infrastructure identity rather than a member.

    Matched case-insensitively against uid *and* mail spellings: the platform
    hands services an email as their identity, but a bind may name either.
    """
    name = (username or "").strip().lower()
    return bool(name) and name in service_principals(cfg)


def scope_claims_to_tenant(claims: dict, tenant: str) -> Optional[tuple[str, list[str]]]:
    """``(user, roles-in-tenant)`` from verified bridge claims, or ``None`` if
    the token does not attest membership of ``tenant``.

    The bridge mints ``roles`` as a ``{tenant: [roles]}`` map covering every
    tenant the user belongs to, and refuses to issue a token at all to a user
    with no groups anywhere. So a tenant absent from that map is one the caller
    is not a member of, and the answer is refusal — not an empty role list.
    Mirrors ``tokenTenantMember`` in the bridge.

    Tokens carrying no ``roles`` map are not bridge sessions (service tokens,
    download tickets); membership is not asserted for them here and the caller
    remains responsible for whatever narrower authority they carry.
    """
    user = claims.get("sub")
    if not user:
        return None
    active = tenant or claims.get("tenant") or "default"
    roles_map = claims.get("roles")
    if isinstance(roles_map, dict):
        if active not in roles_map:
            return None
        return user, strip_reserved_roles(roles_map.get(active) or [])
    return user, []
