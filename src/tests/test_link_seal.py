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

"""seal.py: the sealed link secret behind "Show link & embed code"."""
from __future__ import annotations

import base64
import os
import pathlib

import pytest

from share_service import seal

KEY = os.urandom(32)
UID = "6f1c2a0e-3b7d-4c8e-9f10-1a2b3c4d5e6f"


def test_round_trip():
    s = seal.seal(KEY, UID, "the-secret")
    assert s[:1] == b"\x01"
    assert b"the-secret" not in s
    assert seal.unseal(KEY, UID, s) == "the-secret"


def test_each_seal_uses_a_fresh_nonce():
    assert seal.seal(KEY, UID, "x") != seal.seal(KEY, UID, "x")


def test_bound_to_its_link():
    """A ciphertext copied onto another row must not open there."""
    s = seal.seal(KEY, UID, "the-secret")
    with pytest.raises(seal.SealUnavailable):
        seal.unseal(KEY, "00000000-0000-0000-0000-000000000000", s)


def test_wrong_key_is_unavailable_not_garbage():
    s = seal.seal(KEY, UID, "the-secret")
    with pytest.raises(seal.SealUnavailable):
        seal.unseal(os.urandom(32), UID, s)


def test_no_key_means_nothing_is_kept():
    assert seal.seal(None, UID, "x") is None
    with pytest.raises(seal.SealUnavailable):
        seal.unseal(None, UID, b"\x01" + b"\x00" * 40)


def test_hash_only_row_is_unavailable():
    with pytest.raises(seal.SealUnavailable):
        seal.unseal(KEY, UID, None)


def test_parse_key_forms():
    b64 = base64.urlsafe_b64encode(KEY).decode()
    assert seal.parse_key(b64) == KEY
    assert seal.parse_key(b64.rstrip("=")) == KEY
    assert seal.parse_key(KEY.hex()) == KEY
    assert seal.parse_key("") is None
    assert seal.parse_key("   ") is None


@pytest.mark.parametrize("bad", ["not base64 !!", base64.urlsafe_b64encode(b"short").decode()])
def test_malformed_key_fails_loudly(bad):
    """A typo must fail the start, not quietly disable sealing."""
    with pytest.raises(ValueError):
        seal.parse_key(bad)


def test_config_rejects_a_malformed_key(monkeypatch):
    from share_service.config import Config
    monkeypatch.setenv("SHARE_LINK_SEAL_KEY", "nope")
    with pytest.raises(ValueError):
        Config()


def test_link_json_never_carries_the_sealed_secret():
    """The read routes must stay secret-free; only /reveal opens the seal."""
    src = (pathlib.Path(seal.__file__).parent / "api.py").read_text()
    body = src[src.index("def _link_json("):src.index("# --- helpers")]
    assert "secret_sealed" not in body and "unseal" not in body


def test_public_door_never_reads_the_sealed_secret():
    """Redemption checks the hash only — a missing or wrong key can neither
    admit a guess nor lock a real recipient out."""
    pkg = pathlib.Path(seal.__file__).parent
    for name in ("public.py", "media_door.py", "sessions.py"):
        text = (pkg / name).read_text()
        assert "secret_sealed" not in text and "unseal" not in text, name
