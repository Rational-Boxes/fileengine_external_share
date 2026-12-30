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

"""Postgres access — per-tenant schema isolation (mirrors folder_actions/CSAI).

Connections set ``search_path`` to the tenant's schema so queries are unqualified
and one tenant's rows are unreachable from another's session.
"""
from __future__ import annotations

import logging
import threading
from typing import Optional

import psycopg

from .config import Config
from .schema import ensure_global_directory, ensure_tenant_schema, schema_name

log = logging.getLogger("share_service.db")


def _dsn(config: Config, readonly: bool = False) -> str:
    host = config.pg_replica_host if (readonly and config.pg_replica_host) else config.pg_host
    port = config.pg_replica_port if (readonly and config.pg_replica_host) else config.pg_port
    return (f"host={host} port={port} dbname={config.pg_database} "
            f"user={config.pg_user} password={config.pg_password}")


def connect(config: Config, readonly: bool = False):
    """A plain connection with no schema bound (DDL / cross-tenant admin)."""
    return psycopg.connect(_dsn(config, readonly))


# Tenants whose schema has been ensured in this process.
#
# Guarded, because provisioning is check-then-act: without the lock two threads
# arriving together on a cold process both pass the membership check and run the
# same DDL in separate transactions, which Postgres resolves by killing one with
# DeadlockDetected. Unlike the sibling services this one already honoured the
# memo rather than re-provisioning per call, so the window is a cold start
# only — but a cold start is exactly when several requests arrive at once.
_provisioned: set[str] = set()
_provision_lock = threading.Lock()


def provision_tenant(config: Config, tenant: str) -> str:
    """Ensure the tenant's schema + tables exist (idempotent)."""
    with connect(config) as conn:
        name = ensure_tenant_schema(conn, tenant)
    _provisioned.add(tenant)
    return name


class TenantNotProvisioned(LookupError):
    """``existing_only`` was asked for and the tenant has no schema."""


def _schema_exists(conn, name: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (name,))
        return cur.fetchone() is not None


def connect_for_tenant(config: Config, tenant: str, provision: bool = False,
                       readonly: bool = False, existing_only: bool = False):
    """A connection whose ``search_path`` is the tenant's schema, then public.

    The schema is ensured on the first connection to a tenant in this process.
    A read-only connection never runs DDL — it may be pointed at a replica that
    cannot write, and the primary keeps the schema in sync.

    ``existing_only`` is for unauthenticated callers, whose tenant string is
    caller-supplied: a tenant without a schema raises ``TenantNotProvisioned``
    instead of having one created, so anonymous requests can never drive DDL
    (an existing schema is still brought up to date, as for anyone else).
    """
    # Before connecting: an unusable tenant name raises ValueError here and
    # must not leave an open connection behind.
    name = schema_name(tenant)
    conn = psycopg.connect(_dsn(config, readonly))
    if existing_only and tenant not in _provisioned and not _schema_exists(conn, name):
        conn.close()
        raise TenantNotProvisioned(tenant)
    if provision and not readonly and tenant not in _provisioned:
        with _provision_lock:
            if tenant not in _provisioned:   # another thread may have just done it
                ensure_tenant_schema(conn, tenant)
                # The cross-tenant link directory, ensured alongside the first
                # tenant schema of the process. Public redemptions need it to
                # know WHICH tenant a link belongs to before they can look it
                # up at all.
                ensure_global_directory(conn)
                _provisioned.add(tenant)
    with conn.cursor() as cur:
        cur.execute(f'SET search_path TO "{name}", public')
    return conn


def healthy(config: Config) -> tuple[bool, Optional[str]]:
    """(ok, error) — used by /readyz."""
    try:
        with connect(config) as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return True, None
    except Exception as e:  # pragma: no cover - exercised by @live tests
        return False, str(e)
