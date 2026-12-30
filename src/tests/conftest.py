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

"""Test bootstrap.

``Config()`` reads the environment but does not load ``.env`` — that is
``get_config()``'s job at startup. Tests construct ``Config`` directly (so they
can override individual knobs), so the dotenv load happens once here instead.
Without it the live tests skip themselves for a missing JWT secret that is
sitting in ``.env`` all along, which looks exactly like "no dev environment".
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.normpath(os.path.join(_HERE, "..", ".."))

# Sibling checkout of the FileEngine gRPC client, mirroring how the other
# services bootstrap it when it is not pip-installed.
_PY_IFACE = os.path.normpath(os.path.join(_REPO, "..", "python_interface"))
if os.path.isdir(_PY_IFACE) and _PY_IFACE not in sys.path:
    sys.path.insert(0, _PY_IFACE)

from share_service.config import load_dotenv  # noqa: E402

load_dotenv(os.path.join(_REPO, ".env"))


# --- the live gate ---------------------------------------------------------
#
# The `live` tests need the dev stack. Without it they used to ERROR in
# fixtures (or FAIL as 401/503) rather than skip, so a run on a machine with the
# stack down reported ~170 red results that said nothing about the code. They
# now skip, and the reason names exactly which dependency was unreachable — not
# a generic "no dev environment", which is the trap of a skip that names the
# wrong cause. SHARE_LIVE_REQUIRED=1 turns the skip into a failure (CI, or a
# run that must prove the live suites actually ran).

import socket  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

import pytest  # noqa: E402

_LIVE_DOWN: "list[str] | None" = None


def _probe(host: str, port: int) -> "str | None":
    try:
        with socket.create_connection((host, int(port)), timeout=0.5):
            return None
    except OSError as e:
        return f"{e.__class__.__name__}: {e}"


def _live_unreachable() -> "list[str]":
    global _LIVE_DOWN
    if _LIVE_DOWN is None:
        from share_service.config import Config
        c = Config()
        ldap = urlsplit(c.ldap_uri)
        deps = [
            ("core gRPC", c.grpc_host, c.grpc_port),
            ("LDAP", ldap.hostname or "localhost", ldap.port or (636 if ldap.scheme == "ldaps" else 389)),
            ("Postgres", c.pg_host, c.pg_port),
            ("Redis", c.redis_host, c.redis_port),
        ]
        _LIVE_DOWN = []
        for name, host, port in deps:
            err = _probe(host, port)
            if err:
                _LIVE_DOWN.append(f"{name} {host}:{port} ({err})")
    return _LIVE_DOWN


def pytest_runtest_setup(item):
    if item.get_closest_marker("live") is None:
        return
    down = _live_unreachable()
    if down:
        msg = "live suite needs the dev stack; unreachable: " + "; ".join(down)
        if os.environ.get("SHARE_LIVE_REQUIRED") == "1":
            pytest.fail(msg, pytrace=False)
        pytest.skip(msg)
