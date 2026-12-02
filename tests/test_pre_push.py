# SPDX-License-Identifier: Apache-2.0
"""Run the publication hook with local fixture commits and synthetic ref updates."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest


HOOKS = Path(__file__).resolve().parents[1] / "hooks"
MAIN = "refs/heads/main"


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    calls = tmp_path / "test-runs"
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", EVOCODE_TEST_PUSH_LOG=str(calls))

    def run(*args, stdin=None, check=True):
        return subprocess.run(args, cwd=root, env=env, text=True, input=stdin, check=check,
                              capture_output=True, timeout=20)

    run("git", "init", "-q", "--initial-branch=main")
    run("git", "config", "user.name", "Hook Fixture")
    run("git", "config", "user.email", "hook-test@example.invalid")
    hooks = root / "hooks"
    hooks.mkdir()
    for name in ("pre-push", "_guardrail.sh"):
        shutil.copy2(HOOKS / name, hooks / name)
    runner = hooks / "run-tests.sh"
    runner.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' run >> \"$EVOCODE_TEST_PUSH_LOG\"\n"
        "grep -qx pass fixture.txt && test ! -e untracked-failure\n"
    )
    runner.chmod(0o755)
    (root / "fixture.txt").write_text("pass\n")
    commit(run, "Add passing fixture")
    return root, run, calls


def commit(run, message):
    run("git", "add", "-A")
    run("git", "commit", "-qm", message)
    return run("git", "rev-parse", "HEAD").stdout.strip()


def pre_push(run, *updates):
    stdin = "".join(" ".join(update) + "\n" for update in updates)
    return run("./hooks/pre-push", "origin", "unused-local-remote", stdin=stdin, check=False)


def test_pre_push_runs_clean_committed_tip_once_for_multiple_refs(repository):
    root, run, calls = repository
    tip = run("git", "rev-parse", "HEAD").stdout.strip()
    tag = "refs/tags/fixture-release"
    run("git", "tag", "-a", "fixture-release", "-m", "Fixture release")
    tag_oid = run("git", "rev-parse", tag).stdout.strip()
    dirty = "/" + "Users/fixture/private-data\n"
    (root / "fixture.txt").write_text(dirty)
    (root / "untracked-failure").touch()
    runner = root / "hooks" / "run-tests.sh"
    runner.write_text("#!/bin/sh\nexit 1\n")

    zero = "0" * len(tip)
    result = pre_push(run, (MAIN, tip, MAIN, zero), (tag, tag_oid, tag, zero))

    assert result.returncode == 0, result
    assert calls.read_text().splitlines() == ["run"]
    assert (root / "fixture.txt").read_text() == dirty
    assert (root / "untracked-failure").exists()
    assert runner.read_text() == "#!/bin/sh\nexit 1\n"


def test_pre_push_rejects_failing_commit_with_healthy_worktree(repository):
    root, run, calls = repository
    base = run("git", "rev-parse", "HEAD").stdout.strip()
    (root / "fixture.txt").write_text("fail\n")
    tip = commit(run, "Break committed fixture")
    (root / "fixture.txt").write_text("pass\n")

    result = pre_push(run, (MAIN, tip, MAIN, base))

    assert result.returncode != 0, result
    assert calls.read_text().splitlines() == ["run"]


@pytest.mark.parametrize("base_kind", ["existing", "new", "unavailable"])
def test_pre_push_rejects_private_data_removed_before_tip(repository, base_kind):
    root, run, calls = repository
    base = run("git", "rev-parse", "HEAD").stdout.strip()
    sensitive_file = root / "accidental.txt"
    sensitive = "/" + "Users/fixture/private-data"
    sensitive_file.write_text(sensitive + "\n")
    commit(run, "Add fixture with private data")
    sensitive_file.unlink()
    tip = commit(run, "Remove private data from tip")

    remote_base = {"existing": base, "new": "0" * len(tip), "unavailable": "f" * len(tip)}[base_kind]
    result = pre_push(run, (MAIN, tip, MAIN, remote_base))

    assert result.returncode != 0, result
    assert "private data" in result.stderr.lower(), result
    assert sensitive not in result.stdout + result.stderr
    assert not calls.exists()


def test_pre_push_rejects_committed_work_identity(repository):
    _, run, calls = repository
    base = run("git", "rev-parse", "HEAD").stdout.strip()
    run("git", "-c", "user.email=fixture@" + "ourgapps.com", "commit", "--allow-empty", "-qm", "Work identity")
    tip = run("git", "rev-parse", "HEAD").stdout.strip()

    result = pre_push(run, (MAIN, tip, MAIN, base))

    assert result.returncode != 0 and "work identity" in result.stderr, result
    assert not calls.exists()


def test_pre_push_skips_tests_for_ref_deletion(repository):
    _, run, calls = repository
    tip = run("git", "rev-parse", "HEAD").stdout.strip()

    result = pre_push(run, ("(delete)", "0" * len(tip), "refs/heads/old", tip))

    assert result.returncode == 0, result
    assert not calls.exists()
