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

"""Exact-boundary tests added to kill mutants that survived the existing suite
(src/tests/mutation/cases.py). Each names the boundary it pins. No stack needed."""
from __future__ import annotations

import json
import types
import uuid

import pytest
from fastapi import HTTPException

from share_service import api, links, public

from .test_fuzz_inputs import REACHED, cfg, create_world  # noqa: F401  (fixtures)
from .test_public_tenant_gate import _wire


# --- split_token / secret_matches ---------------------------------------------

@pytest.mark.parametrize("token", ["", ".", "abc", "abc.", ".abc", "..", "\x00"])
def test_split_token_refuses_a_token_without_both_halves(token):
    with pytest.raises(ValueError):
        links.split_token(token)


def test_split_token_splits_on_the_first_dot_only():
    assert links.split_token("uid.sec.ret") == ("uid", "sec.ret")


def test_secret_matches_is_exact():
    s = links.mint_secret()
    h = links.hash_secret(s)
    assert links.secret_matches(s, h)
    assert not links.secret_matches(s + "x", h)
    assert not links.secret_matches("", h)
    assert not links.secret_matches(links.mint_secret(), h)


# --- clamp_expiry: the "now" boundary -------------------------------------------

def test_a_zero_day_ttl_is_refused_as_not_in_the_future(cfg):  # noqa: F811
    with pytest.raises(ValueError, match="future"):
        links.clamp_expiry(cfg, None, 0)


def test_the_cap_binds_an_explicit_far_expiry(cfg):  # noqa: F811
    from datetime import datetime, timedelta, timezone
    far = datetime.now(timezone.utc) + timedelta(days=cfg.max_ttl_days * 10)
    got = links.clamp_expiry(cfg, far, None)
    assert got < far
    assert got <= datetime.now(timezone.utc) + timedelta(days=cfg.max_ttl_days, seconds=5)


# --- _follow_link / _follow_links -----------------------------------------------

def _links_body(n):
    return types.SimpleNamespace(
        follow_links=[api.FollowLinkIn(url=f"https://example.com/{i}", title=f"t{i}") for i in range(n)],
        follow_link_url=None, follow_link_title=None)


def test_exactly_the_maximum_number_of_follow_links_is_accepted():
    out = api._follow_links(_links_body(api.FOLLOW_LINKS_MAX))
    assert [f["url"] for f in out] == [f"https://example.com/{i}" for i in range(api.FOLLOW_LINKS_MAX)]


def test_one_more_than_the_maximum_is_refused():
    with pytest.raises(HTTPException) as e:
        api._follow_links(_links_body(api.FOLLOW_LINKS_MAX + 1))
    assert e.value.status_code == 400 and "at most" in e.value.detail["message"]


@pytest.mark.parametrize("url", [
    "https://user:pw@example.com/", "https://@example.com", "javascript:alert(1)",
    "data:text/html,x", "ftp://example.com", "https://", "https://exa mple.com",
])
def test_a_disguised_or_scripted_follow_link_is_refused(url):
    with pytest.raises(HTTPException) as e:
        api._follow_link(url, "t")
    assert e.value.status_code == 400 and e.value.detail["error"] == "follow_link_invalid"


def test_the_follow_link_title_bound_is_exact():
    assert api._follow_link("https://example.com", "x" * api.FOLLOW_LINK_TITLE_MAX)[1] == \
        "x" * api.FOLLOW_LINK_TITLE_MAX
    with pytest.raises(HTTPException):
        api._follow_link("https://example.com", "x" * (api.FOLLOW_LINK_TITLE_MAX + 1))


def test_an_empty_title_defaults_to_the_host():
    assert api._follow_link("https://Example.com/a", "  ") == ("https://Example.com/a", "example.com")


# --- create_link: recipients ----------------------------------------------------

def _create(w, **body):
    return w.client.post(f"/share/v1/nodes/{uuid.uuid4()}/links", content=json.dumps(body),
                         headers={**w.auth, "Content-Type": "application/json"})


def test_a_verified_link_needs_a_recipient(create_world):
    r = _create(create_world, kind=0, recipients=[])
    assert r.status_code == 400 and "at least one recipient" in r.text
    r = _create(create_world, kind=0, recipients=["  ", ""])     # blank entries do not count
    assert r.status_code == 400 and "at least one recipient" in r.text
    assert create_world.reached == []


def test_the_recipient_cap_is_exact(create_world):
    cap = create_world.cfg.max_recipients
    r = _create(create_world, kind=0, recipients=[f"r{i}@example.com" for i in range(cap)])
    assert r.status_code == 403 and REACHED in r.text, r.text       # accepted: reached the pre-flight
    r = _create(create_world, kind=0, recipients=[f"r{i}@example.com" for i in range(cap + 1)])
    assert r.status_code == 400 and f"at most {cap}" in r.text
    # Duplicates (after normalising case/space) are one recipient, not two.
    r = _create(create_world, kind=0,
                recipients=[f"R{i}@Example.com " for i in range(cap)] + [f"r{i}@example.com" for i in range(cap)])
    assert r.status_code == 403 and REACHED in r.text, r.text


# --- the public door refuses a dead link ----------------------------------------

@pytest.mark.parametrize("state", ["revoked", "expired", "blocked", "exhausted"])
def test_a_link_that_is_not_active_is_the_uniform_404(monkeypatch, state):
    req, denied = _wire(monkeypatch, "live")
    monkeypatch.setattr(public.links, "get", lambda conn, uid: types.SimpleNamespace(status=lambda: state))
    with pytest.raises(HTTPException) as e:
        public._resolve(req, "L1", "secret")
    assert e.value.status_code == 404
    assert denied == [state]
