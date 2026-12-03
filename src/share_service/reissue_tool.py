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

"""One-off: give a creator's live, hash-only links a new SEALED secret.

Links minted before seal.py kept only a hash, so "Show link & embed code"
cannot open them. This rotates each one (exactly what the Share tab's Reissue
does, same audit record) so that afterwards the creator CAN show them. It
prints no secret and no URL: the creator reads the new address in the Share
tab, where the reveal is audited under their own name.

EVERY ADDRESS ALREADY SENT OR EMBEDDED FOR THESE LINKS STOPS WORKING.

    python -m share_service.reissue_tool --tenant T --creator U            # list only
    python -m share_service.reissue_tool --tenant T --creator U --apply
    python -m share_service.reissue_tool --tenant T --creator U --link UID --apply

Refuses to run without SHARE_LINK_SEAL_KEY: a reissue then would just make
another link that cannot be shown again.
"""
from __future__ import annotations

import argparse
import sys

from . import db, links
from .audit import AuditUnavailable
from .config import get_config


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="share_service.reissue_tool")
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--creator", required=True, help="created_by, exactly as stored")
    ap.add_argument("--link", action="append", default=[],
                    help="limit to these link uids (repeatable)")
    ap.add_argument("--apply", action="store_true", help="rotate (default: list only)")
    ap.add_argument("--operator", default="operator",
                    help="recorded as `by` in each audit record")
    a = ap.parse_args(argv)

    cfg = get_config()
    if cfg.link_seal_key is None:
        print("refusing: SHARE_LINK_SEAL_KEY is not set", file=sys.stderr)
        return 2

    conn = db.connect_for_tenant(cfg, a.tenant, provision=True)
    try:
        todo = []
        for l in links.list_for_creator(conn, a.creator, live_only=True):
            if a.link and l.link_uid not in a.link:
                continue
            if l.is_dead:
                continue
            sealed, _ = links.sealed_secret(conn, l.link_uid)
            if sealed is not None:
                continue                      # already showable
            todo.append(l)

        for l in todo:
            label = l.display_name or l.note or ""
            print(f"{l.link_uid}  kind={l.kind}  status={l.status()}  "
                  f"created={l.created_at:%Y-%m-%d}  {label[:60]}")
        print(f"{len(todo)} hash-only live link(s) for {a.creator} in {a.tenant}")
        if not a.apply or not todo:
            return 0

        done = 0
        for l in todo:
            try:
                links.reissue_audited(conn, cfg, l, actor=a.creator, tenant=a.tenant,
                                      by=a.operator)
            except AuditUnavailable:
                print(f"STOPPED at {l.link_uid}: audit unavailable (not rotated)",
                      file=sys.stderr)
                break
            done += 1
        print(f"reissued {done}/{len(todo)}")
        return 0 if done == len(todo) else 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
