#!/usr/bin/env python3
# Copyright (C) 2026 James Hickman — AGPL-3.0-or-later (see the package header).
"""Curated mutation harness: does the suite FAIL when the logic is wrong?

Each case in ``cases.py`` names a source file, an exact text that must occur
exactly once, its mutant, and the pytest selectors expected to fail. One mutant
at a time is written into the working tree, only those tests run, and the
original bytes are ALWAYS restored (try/finally + atexit + signal handlers).

Verdicts:
  killed     the selected tests failed (or timed out) under the mutant
  SURVIVED   they all passed — a test gap (or an equivalent mutant, see report)
  NO-VERDICT they did not run (all skipped / none collected / baseline red);
             a skipped test measures nothing, so this is never counted as killed

Refuses to start if any target file has uncommitted changes, so a restore can
never clobber someone's edits. Usage (from the repo root):

    python3 src/tests/mutation/run_mutations.py            # all cases
    python3 src/tests/mutation/run_mutations.py M03 M07    # some
    python3 src/tests/mutation/run_mutations.py --list

Exit status is non-zero if any mutant survived or had no verdict.
"""
from __future__ import annotations

import atexit
import hashlib
import importlib.util
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=HERE, text=True).strip())
TIMEOUT = int(os.environ.get("MUTATION_TIMEOUT", "300"))


def _load_cases():
    path = Path(os.environ.get("MUTATION_CASES", HERE / "cases.py"))
    spec = importlib.util.spec_from_file_location("mutation_cases", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.CASES, getattr(mod, "PYTEST_ENV", {}), getattr(mod, "PYTEST_ARGS", [])


_pending: dict[Path, bytes] = {}


def _restore_all():
    for path, data in list(_pending.items()):
        path.write_bytes(data)
        _drop_pyc(path)
        _pending.pop(path, None)


def _drop_pyc(path: Path):
    cache = path.parent / "__pycache__"
    if cache.is_dir():
        for pyc in cache.glob(path.stem + ".*.pyc"):
            pyc.unlink(missing_ok=True)


def _on_signal(signum, _frame):
    _restore_all()
    sys.exit(128 + signum)


def _dirty(rel: str) -> bool:
    out = subprocess.run(["git", "status", "--porcelain", "--", rel], cwd=REPO,
                         capture_output=True, text=True, check=True).stdout
    return bool(out.strip())


def _run(selectors, env_extra, args):
    env = {**os.environ, **env_extra, "PYTHONDONTWRITEBYTECODE": "1"}
    cmd = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *args, *selectors]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return "timeout", "", time.time() - t0
    tail = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-300:]
    counts = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|error|errors|skipped|xfailed|xpassed)", tail)}
    if p.returncode == 0 and counts.get("passed", 0) > 0:
        return "pass", tail, time.time() - t0
    if p.returncode == 1 and (counts.get("failed", 0) or counts.get("error", 0) or counts.get("errors", 0)):
        return "fail", tail, time.time() - t0
    return "none", tail, time.time() - t0      # skipped-only / not collected / usage error


def main(argv):
    cases, env_extra, args = _load_cases()
    if "--list" in argv:
        for c in cases:
            print(f"{c['id']:5} {c['file']}: {c['why']}")
        return 0
    # MUTATION_EXCLUDE_TESTS=<regex> drops matching selectors — e.g. to measure
    # which mutants the suite killed BEFORE a set of new tests existed. A case
    # left with no selector is NO-VERDICT, never killed.
    exclude = os.environ.get("MUTATION_EXCLUDE_TESTS")
    if exclude:
        cases = [{**c, "tests": [t for t in c["tests"] if not re.search(exclude, t)]} for c in cases]
    wanted = [a for a in argv if not a.startswith("-")]
    if wanted:
        cases = [c for c in cases if c["id"] in wanted]
    for c in cases:
        if _dirty(c["file"]):
            print(f"refusing: {c['file']} has uncommitted changes (commit or stash them first)")
            return 2
        text = (REPO / c["file"]).read_text()
        n = text.count(c["find"])
        if n != 1:
            print(f"refusing: {c['id']}: find-text occurs {n} times in {c['file']} (must be exactly once)")
            return 2

    atexit.register(_restore_all)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    # Baseline: every selector must pass unmutated, or a "kill" means nothing.
    baseline = {}
    for sel in sorted({s for c in cases for s in c["tests"]}):
        verdict, tail, _ = _run([sel], env_extra, args)
        baseline[sel] = verdict
        if verdict != "pass":
            print(f"baseline not green for {sel}: {verdict} ({tail})")

    rows = []
    for c in cases:
        path = REPO / c["file"]
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        if not c["tests"] or any(baseline[s] != "pass" for s in c["tests"]):
            rows.append((c, "NO-VERDICT", "no selector / baseline not green", 0.0))
            print(f"{c['id']:5} NO-VERDICT  (no selector left, or its baseline is not green)")
            continue
        _pending[path] = original
        try:
            path.write_text(original.decode().replace(c["find"], c["replace"], 1))
            _drop_pyc(path)
            verdict, tail, secs = _run(c["tests"], env_extra, args)
        finally:
            path.write_bytes(original)
            _drop_pyc(path)
            _pending.pop(path, None)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"restore failed for {path}"
        label = {"fail": "killed", "timeout": "killed", "pass": "SURVIVED", "none": "NO-VERDICT"}[verdict]
        rows.append((c, label, tail, secs))
        print(f"{c['id']:5} {label:10} {secs:5.1f}s  {c['file']}  {c['why']}", flush=True)

    print("\n| id | file | mutation | killing tests | result |\n|---|---|---|---|---|")
    for c, label, _tail, _s in rows:
        print(f"| {c['id']} | `{c['file']}` | {c['why']} | {', '.join('`' + t.split('/')[-1] + '`' for t in c['tests'])} | {label} |")
    killed = sum(1 for r in rows if r[1] == "killed")
    print(f"\n{killed}/{len(rows)} killed, "
          f"{sum(1 for r in rows if r[1] == 'SURVIVED')} survived, "
          f"{sum(1 for r in rows if r[1] == 'NO-VERDICT')} no verdict")
    return 0 if killed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
