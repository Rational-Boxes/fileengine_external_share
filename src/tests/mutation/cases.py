# Copyright (C) 2026 James Hickman — AGPL-3.0-or-later (see the package header).
"""Curated mutants for run_mutations.py. Each targets non-trivial logic:
bounds, validation, state precedence, tenant/permission gates, parsers.

Selectors run with the repo's pytest config; PYTEST_ENV adds PYTHONPATH. DB-backed
selectors need SHARE_PG_* pointing at a reachable Postgres, otherwise they skip and
the case is reported NO-VERDICT (never "killed")."""

PYTEST_ENV = {"PYTHONPATH": "src"}
PYTEST_ARGS = []

T = "src/tests/"
L = "src/share_service/links.py"
A = "src/share_service/api.py"

CASES = [
    # --- links.check_max_uses -------------------------------------------------
    dict(id="M01", file=L, why="check_max_uses: negative bound off by one (< 0 -> < -1)",
         find="    if max_uses < 0:\n", replace="    if max_uses < -1:\n",
         tests=[T + "test_unlimited_uses.py", T + "test_fuzz_inputs.py::test_fuzz_check_max_uses_matches_the_documented_rule"]),
    dict(id="M02", file=L, why="check_max_uses: cap comparison > -> >= (cap itself refused)",
         find="    if cap and max_uses > cap:\n", replace="    if cap and max_uses >= cap:\n",
         tests=[T + "test_unlimited_uses.py"]),
    dict(id="M03", file=L, why="check_max_uses: drop-box unlimited guard inverted to downloads",
         find="    if kind == KIND_UPLOAD and cap and max_uses == 0:\n",
         replace="    if kind != KIND_UPLOAD and cap and max_uses == 0:\n",
         tests=[T + "test_unlimited_uses.py"]),
    # --- links.clamp_expiry ---------------------------------------------------
    dict(id="M04", file=L, why="clamp_expiry: past-expiry check <= -> < (ttl_days=0 accepted)",
         find="    if chosen <= now:\n", replace="    if chosen < now:\n",
         tests=[T + "test_no_expiry.py", T + "test_hardening_units.py"]),
    dict(id="M05", file=L, why="clamp_expiry: cap dropped (min(chosen, cap) -> chosen)",
         find="    return min(chosen, cap)\n", replace="    return chosen\n",
         tests=[T + "test_no_expiry.py", T + "test_hardening_units.py"]),
    dict(id="M06", file=L, why="clamp_expiry: no_expiry+explicit conflict check or -> and",
         find="        if requested is not None or ttl_days is not None:\n",
         replace="        if requested is not None and ttl_days is not None:\n",
         tests=[T + "test_no_expiry.py", T + "test_hardening_units.py"]),
    dict(id="M07", file=L, why="clamp_expiry: deployment no-expiry switch ignored",
         find="        if not cfg.allow_no_expiry:\n", replace="        if False:\n",
         tests=[T + "test_no_expiry.py", T + "test_hardening_units.py"]),
    # --- Link state ------------------------------------------------------------
    dict(id="M08", file=L, why="Link.status: revoked no longer wins (precedence)",
         find="        if self.is_revoked:\n            return \"revoked\"\n",
         replace="        if self.is_revoked and not self.is_expired:\n            return \"revoked\"\n",
         tests=[T + "test_link_liveness.py", T + "test_fuzz_inputs.py::test_fuzz_link_status_follows_the_documented_precedence"]),
    dict(id="M09", file=L, why="Link.is_exhausted: unlimited (0) treated as a budget",
         find="        return self.max_uses > 0 and self.uses_consumed >= self.max_uses\n",
         replace="        return self.uses_consumed >= self.max_uses\n",
         tests=[T + "test_link_liveness.py"]),
    dict(id="M10", file=L, why="Link.is_dead: exhausted dropped from the one-way states",
         find='        return self.status() in ("revoked", "expired", "exhausted")\n',
         replace='        return self.status() in ("revoked", "expired")\n',
         tests=[T + "test_link_liveness.py"]),
    dict(id="M11", file=L, why="Link.is_expired: a NULL (no-expiry) link read as expired",
         find="        return (self.expires_at is not None\n                and self.expires_at <= datetime.now(timezone.utc))\n",
         replace="        return (self.expires_at is None\n                or self.expires_at <= datetime.now(timezone.utc))\n",
         tests=[T + "test_link_liveness.py"]),
    # --- tokens / secrets -----------------------------------------------------
    dict(id="M12", file=L, why="split_token: empty uid/secret halves accepted",
         find="    if not sep or not uid or not secret:\n", replace="    if not sep:\n",
         tests=[T + "test_fuzz_inputs.py::test_fuzz_split_token_round_trips_or_refuses",
                T + "test_hardening_units.py"]),
    dict(id="M13", file=L, why="secret_matches: compares the hash to itself (always True)",
         find="    return secrets.compare_digest(hash_secret(secret), bytes(stored_hash))\n",
         replace="    return secrets.compare_digest(bytes(stored_hash), bytes(stored_hash))\n",
         tests=[T + "test_fuzz_inputs.py::test_fuzz_secret_matches_only_the_exact_secret",
                T + "test_hardening_units.py"]),
    # --- api: follow links ----------------------------------------------------
    dict(id="M14", file=A, why="_follow_links: list bound > -> >= (exactly 5 refused)",
         find="    if len(pairs) > FOLLOW_LINKS_MAX:\n", replace="    if len(pairs) >= FOLLOW_LINKS_MAX:\n",
         tests=[T + "test_fuzz_inputs.py::test_fuzz_follow_links_bounds_the_list_before_validating",
                T + "test_hardening_units.py"]),
    dict(id="M15", file=A, why="_follow_link: user:pass@ disguise no longer refused",
         find='    if u.scheme.lower() not in ("http", "https") or not host or "@" in u.netloc:\n',
         replace='    if u.scheme.lower() not in ("http", "https") or not host:\n',
         tests=[T + "test_fuzz_inputs.py::test_fuzz_follow_link_accepts_only_plain_http_addresses",
                T + "test_hardening_units.py"]),
    dict(id="M16", file=A, why="_follow_link: javascript:/data: schemes allowed",
         find='    if u.scheme.lower() not in ("http", "https") or not host or "@" in u.netloc:\n',
         replace='    if not host or "@" in u.netloc:\n',
         tests=[T + "test_fuzz_inputs.py::test_fuzz_follow_link_accepts_only_plain_http_addresses",
                T + "test_hardening_units.py"]),
    dict(id="M17", file=A, why="_follow_link: title length bound dropped",
         find="    if len(title) > FOLLOW_LINK_TITLE_MAX:\n", replace="    if False:\n",
         tests=[T + "test_fuzz_inputs.py::test_fuzz_follow_link_accepts_only_plain_http_addresses",
                T + "test_hardening_units.py"]),
    # --- api: creation validation --------------------------------------------
    dict(id="M18", file=A, why="create_link: verified link without recipients accepted",
         find="    if mode == ACCESS_VERIFIED and not emails:\n", replace="    if False:\n",
         tests=[T + "test_fuzz_inputs.py::test_fuzz_create_link_bodies_never_500_and_validation_holds",
                T + "test_hardening_units.py"]),
    dict(id="M19", file=A, why="create_link: recipient cap > -> >= (max_recipients refused)",
         find="    if len(emails) > cfg.max_recipients:\n", replace="    if len(emails) >= cfg.max_recipients:\n",
         tests=[T + "test_hardening_units.py"]),
    dict(id="M20", file=A, why="create_link: claimed/open allowed on non-media kinds",
         find="    if not is_media and mode != ACCESS_VERIFIED:\n", replace="    if False:\n",
         tests=[T + "test_media_links.py::test_claimed_and_open_are_refused_for_every_other_kind"]),
    dict(id="M21", file=A, why="erasure gate widened to tenant_admin",
         find="    return any(caller.has_role(r) for r in ERASURE_ROLES)\n",
         replace="    return any(caller.has_role(r) for r in ERASURE_ROLES) or caller.has_role(\"tenant_admin\")\n",
         tests=[T + "test_destruction_gate.py"]),
    # --- tenancy --------------------------------------------------------------
    dict(id="M22", file="src/share_service/tenant_access.py",
         why="scope_claims_to_tenant: a tenant absent from the roles map admitted",
         find="        if active not in roles_map:\n            return None\n",
         replace="        if active not in roles_map:\n            return user, []\n",
         tests=[T + "test_tenant_membership_invariant.py"]),
    dict(id="M23", file="src/share_service/public.py",
         why="public door: link status check dropped (revoked links redeem)",
         find='    if link.status() != "active":\n        conn.close()\n',
         replace='    if False:\n        conn.close()\n',
         tests=[T + "test_public_tenant_gate.py", T + "test_hardening_units.py"]),
    # --- DB-backed (need Postgres; NO-VERDICT without it) -----------------------
    dict(id="M24", file=A, why="add_recipient: a dead link can be widened again",
         find="""        if link.is_dead:
            raise HTTPException(
                status.HTTP_409_CONFLICT,""",
         replace="""        if False:
            raise HTTPException(
                status.HTTP_409_CONFLICT,""",
         tests=[T + "test_recipient_widening.py"]),
    dict(id="M25", file=L, why="console status filter: exhausted SQL ignores the budget",
         find="""                  "AND l.max_uses > 0 AND l.uses_consumed >= l.max_uses"),""",
         replace="""                  "AND l.max_uses > 0"),""",
         tests=[T + "test_admin_console_status_filter.py"]),
    # --- fix/hardening-findings regressions ------------------------------------
    dict(id="M26", file="src/share_service/public.py",
         why="public door: an unknown X-Tenant is provisioned again (existing_only dropped)",
         find="provision=True, existing_only=True)", replace="provision=True, existing_only=False)",
         tests=[T + "test_fuzz_found_bugs.py::test_an_anonymous_x_tenant_does_not_provision_a_schema"]),
    dict(id="M27", file=A, why="create_link: negative budgets accepted again (lower bound dropped)",
         find="        if not 0 <= value <= top:\n", replace="        if not value <= top:\n",
         tests=[T + "test_fuzz_found_bugs.py::test_negative_budgets_are_refused_before_the_preflight"]),
    dict(id="M28", file=L, why="clamp_expiry: OverflowError escapes again (500)",
         find="        except OverflowError:\n", replace="        except ZeroDivisionError:\n",
         tests=[T + "test_fuzz_found_bugs.py::test_huge_ttl_days_is_a_400_not_a_500"]),
    dict(id="M29", file="src/share_service/app.py",
         why="422 handler echoes the raw input again",
         find='        return JSONResponse({"detail": _safe_validation_errors(exc.errors())},',
         replace='        return JSONResponse({"detail": exc.errors()},',
         tests=[T + "test_fuzz_found_bugs.py::test_a_422_echoing_nan_or_a_lone_surrogate_is_not_a_500"]),
]
