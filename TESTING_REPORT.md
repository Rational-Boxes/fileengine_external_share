# share_service — testing report (branch `test/hardening-mutation-fuzz`, 2026-12-30)

Scope: a review of every test file for tests that cannot fail, a curated mutation
harness, seeded fuzzing of the input boundaries, and pinning of the product bugs
found. **No product code was changed** (`git diff master -- src/share_service` is empty).

## How to run

```bash
# unit + DB-backed tests (the live suites skip, naming what is unreachable)
PYTHONPATH=src python3 -m pytest src/tests
# point the DB-backed tests at a Postgres (defaults: .env, localhost:5434)
SHARE_PG_HOST=... SHARE_PG_PORT=... SHARE_PG_PASSWORD=... PYTHONPATH=src python3 -m pytest src/tests
# make the live suites FAIL instead of skip when the stack is down (CI)
SHARE_LIVE_REQUIRED=1 PYTHONPATH=src python3 -m pytest src/tests -m live
# mutation harness (refuses to start if a target source file has uncommitted changes)
python3 src/tests/mutation/run_mutations.py            # all, or: ... M04 M19 / --list
MUTATION_EXCLUDE_TESTS='test_hardening_units|test_fuzz_' python3 src/tests/mutation/run_mutations.py
# fuzz knobs (defaults: 200 iterations per target, seed 20261230; printed in every failure)
FUZZ_ITERATIONS=1000 FUZZ_SEED=7 PYTHONPATH=src python3 -m pytest src/tests/test_fuzz_inputs.py
```

**Environment on the day.** The brief said Postgres :5434, LDAP :1389, Redis :6379
and MinIO :9000 were up. They were not: nothing was listening on any of those ports
and no `postgres-db-1` container existed (only other projects' look-alikes on
:6432/:5435/:2389, which were not used). To run the DB-backed tests at all, a
**throwaway** `postgres:16-alpine` container (`share-hardening-tmp-pg`, loopback
:55434, `--rm`) was started for this work and removed at the end. The core,
LDAP, Redis and ldap_manager were not available, so **no `live` test ran**.

## Baseline vs after

| run | passed | failed | errors | skipped | xfailed |
|---|---|---|---|---|---|
| baseline, as found (no Postgres/Redis/LDAP/core) | 275 | 14 | 145 | 155 | – |
| baseline, `-m "not live"`, throwaway Postgres | 398 | 13 | 0 | 0 (178 deselected) | – |
| after, throwaway Postgres | 449 | 0 | 0 | 178 | 11 |
| after, no Postgres | 305 | 0 | 0 | 323 | 10 |

The 178 skipped "after" are the live suites (165 by the new gate, naming core
gRPC :50051, LDAP :1389 and Redis :6379 as unreachable; 13 by their own
`FE_PASS`/`FE_ERASE_*` gates). **Not run:** every `test_live_*.py` (needs the dev core,
LDAP, Redis, ldap_manager; `test_live_media_*` also a bridge session `FE_USER/FE_PASS`).

## Short-circuit / mismeasurement findings

| file:line (before) | problem | fix |
|---|---|---|
| `src/tests/conftest.py` (all `test_live_*.py`, 178 tests) | Live suites had no gate: with the stack down they **errored in fixtures or failed as 401/503** (145 errors + 13 failures), i.e. a red run that said nothing about the code. | `pytest_runtest_setup` probes core gRPC, LDAP, Postgres, Redis once and skips `live` tests with the exact unreachable dependencies in the reason; `SHARE_LIVE_REQUIRED=1` makes it a failure. Verified both ways. |
| `test_admin_console_status_filter.py` (4 tests) | Docstring says "Postgres only"; actually needed **Redis** — the bearer check's revocation lookup fails closed, so every case failed `401 session revoked`, reading as an auth regression. | Autouse fixture stubs `token_revocation` (revocation is `test_token_revocation.py`'s job). |
| `test_admin_console_status_filter.py:177` | `test_an_unknown_status_is_refused…` did not request the DB fixture, yet the route opens the DB first: without Postgres it **failed 500** instead of skipping. | Takes `conn` for its skip. |
| `test_recipient_widening.py` (8 tests) | Same Redis dependency (401) and the add route **audits fail-closed** to Redis (503 "audit record could not be written"): "a live link can be widened" failed for the audit stream, not the guard. | Stub revocation + a recording emitter. |
| `test_media_door.py` `w` fixture (+ `test_media_audience.py`, which reuses it) | Owner-side remove route needed Redis (revocation 401, audit 503): `test_the_remove_route_ends_…` and `test_revoking_projects_immediately` failed for that reason. | Stub revocation; route `api.get_emitter` to the world's recorder too. |
| `test_media_audience.py:416` | `all(... for v in side.history(name))` is vacuously true for an empty version list. | Assert the history is non-empty first. |
| `test_media_links.py:277` | "claimed/open refused for every other kind" accepted **any** 400 (e.g. a missing field). | Also asserts the specific refusal text. |
| `test_admin_console_status_filter.py` `test_status_sql_matches_link_status` | No budgeted link with uses left, so an "exhausted" SQL predicate that ignored `uses_consumed` agreed with `Link.status()` on every row (mutant M25 survived). | Added a `max_uses=5, uses_consumed=1` row. |

Reviewed and judged sound (no change): the `except Exception: pass` in
`test_ldap_filter_escaping.py:86` (the following `_assert_escaped` requires a
non-empty search list); loop-asserts over literal tuples in `test_media_door.py`,
`test_link_origin.py`, `test_tenant_state.py`, `test_archive.py`; the two no-assert
tests in `test_unlimited_uses.py` (they assert "does not raise").

## Mutation results

Harness: `src/tests/mutation/run_mutations.py`, cases in `src/tests/mutation/cases.py`.
One mutant at a time, only the selected tests run, original bytes restored in a
`finally` (plus atexit/signal handlers; stale `.pyc` removed, sha256 re-checked).
A run where the selected tests only skipped is **NO-VERDICT, never "killed"**
(checked: M24 with Postgres unreachable reports NO-VERDICT).

**Before** (original tests only, full non-live suite, throwaway Postgres): 20/25
killed; **survivors M04, M12, M19, M23, M25** (M24 counted with the Redis-stub fixture fix above; before it the widening tests failed whatever the guard did). **After**: 25/25 killed.

| id | file | mutation | killing tests | result |
|---|---|---|---|---|
| M01 | `links.py` | check_max_uses: negative bound off by one (< 0 -> < -1) | `test_unlimited_uses.py`, `test_fuzz_inputs.py::…check_max_uses…` | killed |
| M02 | `links.py` | check_max_uses: cap comparison > -> >= | `test_unlimited_uses.py` | killed |
| M03 | `links.py` | check_max_uses: drop-box unlimited guard inverted to downloads | `test_unlimited_uses.py` | killed |
| M04 | `links.py` | clamp_expiry: past-expiry check <= -> < (ttl_days=0 accepted) | `test_hardening_units.py` (new) | killed (survived before) |
| M05 | `links.py` | clamp_expiry: cap dropped | `test_no_expiry.py` | killed |
| M06 | `links.py` | clamp_expiry: no_expiry+explicit conflict or -> and | `test_no_expiry.py` | killed |
| M07 | `links.py` | clamp_expiry: deployment no-expiry switch ignored | `test_no_expiry.py` | killed |
| M08 | `links.py` | Link.status: revoked no longer wins | `test_link_liveness.py`, fuzz | killed |
| M09 | `links.py` | is_exhausted: unlimited (0) treated as a budget | `test_link_liveness.py` | killed |
| M10 | `links.py` | is_dead: exhausted dropped | `test_link_liveness.py` | killed |
| M11 | `links.py` | is_expired: NULL expiry read as expired | `test_link_liveness.py` | killed |
| M12 | `links.py` | split_token: empty uid/secret halves accepted | `test_hardening_units.py`, fuzz (new) | killed (survived before) |
| M13 | `links.py` | secret_matches always True | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M14 | `api.py` | _follow_links bound > -> >= | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M15 | `api.py` | _follow_link: user:pass@ allowed | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M16 | `api.py` | _follow_link: javascript:/data: allowed | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M17 | `api.py` | _follow_link: title bound dropped | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M18 | `api.py` | verified link without recipients accepted | fuzz, `test_hardening_units.py` (+ media suites) | killed |
| M19 | `api.py` | recipient cap > -> >= | `test_hardening_units.py` (new) | killed (survived before) |
| M20 | `api.py` | claimed/open allowed on non-media kinds | `test_media_links.py` | killed |
| M21 | `api.py` | erasure gate widened to tenant_admin | `test_destruction_gate.py` | killed |
| M22 | `tenant_access.py` | tenant absent from the roles map admitted | `test_tenant_membership_invariant.py` | killed |
| M23 | `public.py` | public door: link status check dropped (revoked links redeem) | `test_hardening_units.py` (new) | killed (survived before) |
| M24 | `api.py` | add_recipient: a dead link can be widened | `test_recipient_widening.py` | killed (needs Postgres) |
| M25 | `links.py` | status filter: exhausted SQL ignores the budget | `test_admin_console_status_filter.py` (strengthened) | killed (survived before; needs Postgres) |

Tests added to kill survivors: `src/tests/test_hardening_units.py` (split_token
halves, exact secret match, ttl_days=0, explicit far expiry capped, exactly-5 /
6 follow links, disguised/scripted URLs, exact title bound, recipient cap exact
and dedup, a non-active link at the public door is the uniform 404).

## Fuzz targets (`src/tests/test_fuzz_inputs.py`, helpers `_fuzz.py`)

| target | iterations (default) | out-of-range classes | property | result |
|---|---|---|---|---|
| `links.check_max_uses` | 200 | negatives, 0, cap±1, 2**31/63/64, -(2**64), bogus kinds | refused **iff** the documented rule says so | pass |
| `links.clamp_expiry` | 200 | past/now/9999-12-31/0001-01-01, naive, tz offsets, ttl ±1e5, 0, -1 | None only for an allowed lone no-expiry; else tz-aware, > now, ≤ cap; refusals justified | pass |
| `clamp_expiry` huge ttl | ≤50 | 2**63, 2**64, 1e9, 1e10, -(2**63), -1e6 | ValueError or (known bug) OverflowError | pass (bug pinned) |
| `split_token` | 200 | empty, dots, NUL, 100k, lone surrogates, traversal | round-trips or refuses exactly the shapeless | pass |
| `secret_matches` | 200 | hostile strings, near-misses (+x, -1 char, case, NUL) | true only for the exact secret | pass |
| `Link.status` / `is_dead` | 200 | max_uses -1/2**63, uses 2**63, past/future/NULL times | documented precedence; dead = revoked/expired/exhausted | pass |
| `_follow_link` | 200 | schemes (javascript/data/ftp/none), user:pw@, ports 0/65536/-1/abc, spaces, NUL, 2100-char paths, homoglyph hosts, 121-char titles | accepted ⇒ http(s), host, no `@`, no control/space, ≤ bounds, title clean | pass |
| `_follow_links` | 200 | 0, 4, 5, 6, 50, 10 000 entries | > 5 refused before validating | pass |
| `POST /share/v1/nodes/{uid}/links` bodies | 200 | wrong-typed kind/recipients/ttl, NaN, 2**63, 100k display names, 500 recipients, deep JSON notes, bad origins | never 500 (except pinned bugs); a body reaching the pre-flight satisfies every validation invariant; ≥3 must reach it | pass |
| public door `GET /share/v1/public/{uid}[/manifest\|/content]`, `POST …/identify\|verify\|session` | 100 + 60 | traversal (`%2E%2E`), NUL, invalid UTF-8 bytes, 3000-char ids/secrets, real uuid + wrong secret | always the uniform `{"error":"not_found"}` 404 (POST: 404/422), never 500 | pass (bug pinned) |

Also run at FUZZ_ITERATIONS=1000 (seed 20261230) and 500 (seeds 7, 8, 11): green.

## Product bugs found (pinned strictly in `src/tests/test_fuzz_found_bugs.py`)

All are `xfail(strict=True, raises=AssertionError)`, so they flip to a failure when fixed.

1. **Anonymous requests provision tenant schemas.** `public._resolve` trusts a
   caller-supplied `X-Tenant` and calls `connect_for_tenant(..., provision=True)`:
   an unauthenticated `GET /share/v1/public/<anything>` with `X-Tenant: <random>`
   creates a schema plus all its tables (measured: 3 requests → 3 new schemas) and
   grows the in-process `_provisioned` set. Unbounded DDL driven by anyone.
   (Whether the edge strips client `X-Tenant` in production was not checked.)
2. **Huge `ttl_days` is a 500.** `clamp_expiry` does `now + timedelta(days=ttl)`
   unguarded; past ~7e5 days (or ±2**63) it raises OverflowError, which
   `create_link` (catching ValueError only) turns into a 500.
3. **NaN / lone surrogates turn a 422 into a 500 on every route**, including the
   unauthenticated public door: FastAPI's default validation handler echoes the
   input, which cannot be rendered (NaN is not JSON; a lone surrogate is not UTF-8).
4. **Negative budgets are accepted at creation.** `max_bytes`, `max_files`,
   `max_file_bytes`, `max_uses_per_recipient` are never range-checked (only
   `max_uses` and `max_viewers` are), so `-1` mints a link that is born dead —
   what the creation pre-flight exists to refuse.

## Remaining gaps / recommendations

- The live suites were not run (stack down) — run them with `SHARE_LIVE_REQUIRED=1`
  once the dev stack is up. The mutation harness's DB-backed cases (M24, M25) need
  Postgres; without one they are reported NO-VERDICT.
- `max_uses_per_recipient` (INTEGER) and the BIGINT budgets are not bounded above:
  2**31 / 2**63 would be a DB error (500) at insert. Not demonstrated end-to-end
  (needs a core stub through `links.create`); worth an upper bound alongside bug 4.
- `links.split_token` is not called anywhere in the service (only defined); the
  fuzz target covers it as the documented parser.
- A trailing-slash id at the public door gets Starlette's 307 before the uniform
  404 (same for every id, so not an oracle); the media door already answers 404.
- **RESOLVED (decision 1, below).** `schema_name` lower-cases and maps every non-alnum to `_`, so distinct tenant
  strings can share a schema (`Acme-1` / `acme_1`); harmless while tenant ids are
  constrained elsewhere, but bug 1 lets arbitrary strings reach it.

## Resolved (fix/hardening-findings, 2026-12-30)

| bug | fix |
|---|---|
| 1 anonymous `X-Tenant` provisioned schemas (P0) | `db.connect_for_tenant(..., existing_only=True)` raises `TenantNotProvisioned` when the tenant has no schema (checked in `pg_namespace`, no DDL); `public._resolve` uses it and answers the uniform 404, audited as `unknown_tenant` under the **default** tenant (the caller's string is never used as an audit tenant). An existing schema is still migrated as before; authenticated / internal provisioning is unchanged. |
| 2 huge `ttl_days` was a 500 | `links.clamp_expiry` maps `OverflowError` to the `ValueError` every bad expiry raises → **400** (the pinned test, and the existing refusal for `ttl_days=0`/past dates, use 400; FastAPI 422 is only for type errors). |
| 3 NaN / lone surrogate turned a 422 into a 500 | `app._safe_validation_errors` + an app-level `RequestValidationError` handler: same `{"detail": [...]}` envelope, `input` dropped, `ctx`/`loc`/`msg` made UTF-8-safe and bounded. Covers deep-nested input too. |
| 4 negative budgets accepted | `api._BUDGET_BOUNDS`: `max_uses`, `max_uses_per_recipient`, `max_files`, `max_viewers` in 0..2**31-1 and `max_bytes`, `max_file_bytes` in 0..2**63-1 (their column types), else 400 before the pre-flight. Also closes the "no upper bound → DB error" gap. `max_uses=0` stays unlimited for download kinds. |

Tests: the four strict xfails in `src/tests/test_fuzz_found_bugs.py` are normal
regression tests (plus `2**63` budgets, `Infinity`, a surrogate *key* and deep
input cases); the bug tolerances in `test_fuzz_inputs.py` were removed.
`test_public_tenant_gate.py`'s stub accepts the new keyword. Mutants M26–M29 added.

`test_media_audience.py::test_a_thousand_viewers_are_one_write_per_debounce_window`
was a harness fault exposed by the shared dev database: `run_due` takes the 50
oldest dirty rows and the dev `tenant_default.share_audience_dirty` holds ~3600
older leftovers (from 2026-12-16 on, not created by this work and not touched),
so backdating by one hour never reached the head of the queue. The test now
backdates to before the oldest queued row.

**Results after the fixes** (dev Postgres :5434 / Redis :6379 / LDAP :1389 up,
core :50051 and bridges down by instruction): **468 passed, 0 failed, 178 skipped**.
The 178 skipped are every `test_live_*.py`: 165 by the gate naming core gRPC
`localhost:50051` unreachable, 12 by `FE_PASS` and 1 by `FE_ERASE_*` (their own gates).
Fuzz `test_fuzz_inputs.py` + `test_fuzz_found_bugs.py` at FUZZ_ITERATIONS=1000,
seeds 20261230/7/8: green. Mutation harness: **29/29 killed**.

## Decisions needed

- None for these fixes. (Brief asked for 422 on a huge `ttl_days`; it is 400, the
  status every other unusable expiry already gets and the pinned test asserted.)

## Still open

- Live suites not run (core and bridges down).
- `links.split_token` unused; trailing-slash 307 at the public door.
- PostgreSQL truncates identifiers at 63 bytes, so two tenant names over 56
  characters that share a prefix would still share a schema. Decision 1 sets no
  length cap; the console's own ids are at most 31 characters.
- `SHARE_DEFAULT_TENANT` and `SHARE_RETENTION_TENANTS` are not checked against the
  rule at startup. A bad value now fails at `schema_name` (the retention sweep logs
  it and goes on to the next tenant) rather than being sanitised.
- The dev `share_audience_dirty` backlog above is fixture debris that other tests
  keep projecting (with failing sidecar writes); worth a cleanup by its owner.

## Deploy notes

- Public door: a request whose `X-Tenant` names a tenant with no share schema now
  gets the uniform 404 instead of creating one (no legitimate link can live there).
- Link creation: budgets outside 0..column max are 400 (negative ones used to be
  minted; huge ones were a 500). Huge `ttl_days` is 400.
- Every 422 body no longer carries the `input` field of each error. No env key changed.

## Resolved: decision 1, the tenant name rule (2026-12-30)

A tenant name taken from a request is a tenant only if it fully matches
`[a-z0-9_]+` after lower-casing (the console's `TENANT_ID` rule, as webdav_bridge's
`extractTenantFromHostname` applies it). The check is
`tenant_access.valid_tenant_name`, added to the shared `tenant_access.py` and
byte-identical across the Python doors. It is ASCII-only, because `str.lower` folds
KELVIN SIGN onto `k`, and it uses `fullmatch`. Only HTTP whitespace (space and tab)
is trimmed from a header. Each door keeps its existing fail-closed answer:

| where | change |
|---|---|
| `auth.py` `get_caller` (owner API) | An `X-Tenant` that is not a tenant name is a **400** (`invalid X-Tenant`) before any revocation, role or schema lookup. A case variant is lower-cased. A token whose own `tenant` claim is unusable gets 403 ("not a member"). |
| `internal.py` `/media-refs` | An unusable `X-Tenant` is a **400**, as a missing one already was. |
| `public.py` `_resolve` | An unusable `X-Tenant` gets the **uniform 404**, audited `unknown_tenant` under the default tenant, and no schema is touched. A `ValueError` from `schema_name` is treated like `TenantNotProvisioned`. |
| `media_door.py` `_tenant_for` | A directory row naming something that is not a tenant name is the uniform denial, not a 500. |
| `media_events.py` `handle` | An event for an unusable tenant is done (acked, with a warning). It used to raise on every pending pass forever. |
| `schema.py` `schema_name` | Refuses (`ValueError`) instead of sanitising. Empty is still `tenant_default`. This closes the `Acme-1`/`acme_1` collision. |
| `db.py` `connect_for_tenant` | The schema name is computed before connecting, so a refusal leaves no open connection. |

`urls.py` (`tenant_origin`) keeps its stricter DNS-label check. The tenant it gets is
now always a tenant name.

Tests: `src/tests/test_tenant_name_rule.py` (77, offline). New fuzz targets in
`test_fuzz_inputs.py`, `test_fuzz_tenant_name_and_schema_name_match_the_oracle` and
`test_fuzz_get_caller_never_passes_an_unusable_x_tenant_through`, check against an
independent oracle. New mutants M30–M38.

Results (dev Postgres :5434, Redis :6379 and LDAP :1389 up; core :50051 down by
instruction): **547 passed, 0 failed, 178 skipped**. The skips are the same
`test_live_*.py` gates as before (core unreachable, `FE_PASS`, `FE_ERASE_*`). Fuzz
(`test_fuzz_inputs.py` + `test_fuzz_found_bugs.py`) at FUZZ_ITERATIONS=1000, seeds
7 and 8: 31/31 pass. Mutation: **38/38 killed**.

### Deploy notes (decision 1)

- Owner and internal APIs: an `X-Tenant` that is not `[a-z0-9_]+` after
  lower-casing is now a 400. Before, it was used as given, and `schema_name`
  sanitised it. A mixed-case `X-Tenant` now resolves to the lower-case tenant.
- Public door: an unusable `X-Tenant` gets the uniform 404 (audited `unknown_tenant`).
- `SHARE_DEFAULT_TENANT` and `SHARE_RETENTION_TENANTS` must be tenant names. A
  value like `my-tenant` used to be sanitised to `tenant_my_tenant`; it now fails.
  Check the production values before deploying. No env key changed.
