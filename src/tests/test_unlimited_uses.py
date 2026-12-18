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

"""`check_max_uses` — "Limit downloads" off on the Share tab sends max_uses 0.

A download link may be unlimited whatever SHARE_MAX_USES_CAP says; the cap
only bounds a number the creator chose. A drop box keeps a mandatory session
bound, since max_uses is one of its four flood bounds (spec §6.4).
"""
from __future__ import annotations

import pytest

from share_service import links
from share_service.config import Config
from share_service.schema import KIND_FILE_DOWNLOAD, KIND_FOLDER_DOWNLOAD, KIND_UPLOAD


@pytest.fixture
def cfg(monkeypatch):
    monkeypatch.delenv("SHARE_MAX_USES_CAP", raising=False)
    c = Config()
    assert c.max_uses_cap == 100
    return c


@pytest.mark.parametrize("kind", [KIND_FILE_DOWNLOAD, KIND_FOLDER_DOWNLOAD])
def test_a_download_link_may_be_unlimited_under_a_cap(cfg, kind):
    links.check_max_uses(cfg, kind, 0)


@pytest.mark.parametrize("kind", [KIND_FILE_DOWNLOAD, KIND_FOLDER_DOWNLOAD, KIND_UPLOAD])
def test_the_cap_still_binds_a_chosen_number(cfg, kind):
    links.check_max_uses(cfg, kind, 1)
    links.check_max_uses(cfg, kind, cfg.max_uses_cap)
    with pytest.raises(ValueError):
        links.check_max_uses(cfg, kind, cfg.max_uses_cap + 1)


def test_a_drop_box_may_not_be_unlimited_under_a_cap(cfg):
    with pytest.raises(ValueError, match="between 1 and"):
        links.check_max_uses(cfg, KIND_UPLOAD, 0)


def test_negative_is_refused(cfg):
    with pytest.raises(ValueError, match="0 \\(unlimited\\) or more"):
        links.check_max_uses(cfg, KIND_FILE_DOWNLOAD, -1)


def test_cap_zero_accepts_anything_non_negative(monkeypatch):
    monkeypatch.setenv("SHARE_MAX_USES_CAP", "0")
    c = Config()
    for kind in (KIND_FILE_DOWNLOAD, KIND_FOLDER_DOWNLOAD, KIND_UPLOAD):
        links.check_max_uses(c, kind, 0)
        links.check_max_uses(c, kind, 10_000)
