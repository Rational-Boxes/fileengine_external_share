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

"""The link secret, kept so its creator can see it again.

Until this module a link's secret existed once, in the creation response; the
row kept only ``sha256(secret)``. A creator who did not copy the URL, email
HTML or embed code at that moment had no way back to it. Now the row ALSO keeps
the secret sealed with AES-256-GCM under ``SHARE_LINK_SEAL_KEY``.

What did not change:

* Redemption still checks ``secret_hash``. The sealed copy is never read on
  the public door, so a missing or wrong key cannot let a guess in and cannot
  lock a real recipient out.
* ``_link_json`` never carries it. Only the creator's reveal route opens it,
  and that route is audited fail-closed.

The key is derived on the Ansible controller from AT_REST_KEY (HKDF-SHA256,
info ``fileengine/share-link-key/v1``), like the audit archive key, so this
service never holds the master key. A database dump on its own reveals
nothing: it holds the hash and the ciphertext, and neither is the URL.

The sealed value is bound to its ``link_uid`` (the AEAD's associated data).
Copying one row's ciphertext onto another link does not open.

Format: ``0x01 || nonce(12) || ciphertext+tag``.
"""
from __future__ import annotations

import base64
import binascii
import os
from typing import Optional

_VERSION = b"\x01"
_NONCE = 12
_AAD = b"fileengine/share-link/v1\x00"


class SealUnavailable(RuntimeError):
    """No key configured, or the stored value does not open under it."""


def parse_key(raw: str) -> Optional[bytes]:
    """``SHARE_LINK_SEAL_KEY`` -> 32 bytes, or None when unset.

    Accepted as urlsafe base64 (what the Ansible filter emits) or 64 hex
    characters. Anything else raises: a typo'd key that silently disabled
    sealing would only be discovered the day someone needs the link back.
    """
    v = (raw or "").strip()
    if not v:
        return None
    try:
        key = bytes.fromhex(v) if len(v) == 64 else base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    except (ValueError, binascii.Error) as e:
        raise ValueError(f"SHARE_LINK_SEAL_KEY is neither base64 nor 64 hex characters: {e}")
    if len(key) != 32:
        raise ValueError(f"SHARE_LINK_SEAL_KEY must decode to 32 bytes, got {len(key)}")
    return key


def _aead(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def seal(key: Optional[bytes], link_uid: str, secret: str) -> Optional[bytes]:
    """The stored form, or None when no key is configured (the link can then
    be reissued but never revealed)."""
    if not key:
        return None
    nonce = os.urandom(_NONCE)
    ct = _aead(key).encrypt(nonce, secret.encode("utf-8"), _AAD + link_uid.encode())
    return _VERSION + nonce + ct


def unseal(key: Optional[bytes], link_uid: str, sealed: Optional[bytes]) -> str:
    if not key:
        raise SealUnavailable("no SHARE_LINK_SEAL_KEY configured")
    if not sealed:
        raise SealUnavailable("this link's secret was not kept")
    blob = bytes(sealed)
    if blob[:1] != _VERSION or len(blob) < 1 + _NONCE + 16:
        raise SealUnavailable("unrecognised sealed value")
    from cryptography.exceptions import InvalidTag
    try:
        pt = _aead(key).decrypt(blob[1:1 + _NONCE], blob[1 + _NONCE:],
                                _AAD + link_uid.encode())
    except InvalidTag:
        # Wrong key (a re-keyed deployment) or a value moved between rows.
        raise SealUnavailable("the sealed secret does not open under this key")
    return pt.decode("utf-8")
