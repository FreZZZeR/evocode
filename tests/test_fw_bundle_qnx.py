# SPDX-License-Identifier: Apache-2.0
"""Adapter behavior on QNX images without standalone chown/rmdir utilities."""
import os
import shlex
import subprocess
import sys

import pytest

from evocode import fw_bundle as bundle


@pytest.mark.parametrize("owner", ((0, 0), (12, 34)))
def test_matching_ownership_does_not_require_chown(monkeypatch, owner):
    commands = []

    def run(client, command):
        commands.append(shlex.split(command))
        if commands[-1][0] == "ls":
            return 0, "-rw------- 1 %d %d 7 Nov 23 2026 /stage\n" % owner, ""
        if commands[-1][0] == "chown":
            return 127, "", "chown: not found"
        return 0, "", ""

    monkeypatch.setattr(bundle.fw, "run", run)
    bundle.SshRemote(object()).set_metadata("/stage", dict(mode=0o755, uid=owner[0], gid=owner[1]))
    assert commands == [["ls", "-ldn", "/stage"], ["chmod", "0755", "/stage"]]


def test_missing_chown_rejects_required_ownership_change(monkeypatch):
    commands = []

    def run(client, command):
        commands.append(shlex.split(command))
        if commands[-1][0] == "ls":
            return 0, "-rw------- 1 0 0 7 Nov 23 2026 /stage\n", ""
        return 127, "", "chown: not found"

    monkeypatch.setattr(bundle.fw, "run", run)
    with pytest.raises(bundle.BundleError, match="chown"):
        bundle.SshRemote(object()).set_metadata("/stage", dict(mode=0o755, uid=12, gid=34))
    assert commands == [["ls", "-ldn", "/stage"], ["chown", "12:34", "/stage"]]


def _utility(path, body):
    path.write_text("#!%s\n" % sys.executable + body)
    path.chmod(0o755)


@pytest.mark.parametrize("native", (False, True), ids=("qnx-find", "standalone-rmdir"))
@pytest.mark.parametrize("nonempty", (False, True), ids=("empty", "owner-token"))
def test_empty_directory_cleanup_never_descends_or_removes_owner(monkeypatch, tmp_path, native, nonempty):
    commands = tmp_path / "bin"
    commands.mkdir()
    invoked = tmp_path / "invoked"
    # Model the documented QNX 6.5 primitive: -remove! invokes rmdir() for a
    # directory, and a false predicate need not make find's exit status nonzero.
    _utility(commands / "find", """import os, sys
from pathlib import Path
assert sys.argv[2:] == ['-prune', '-type', 'd', '-remove!']
Path(%r).write_text('find')
path = sys.argv[1]
if os.path.isdir(path) and not os.path.islink(path):
    try:
        os.rmdir(path)
    except OSError:
        pass
""" % str(invoked))
    if native:
        _utility(commands / "rmdir", """import os, sys
from pathlib import Path
assert len(sys.argv) == 2
Path(%r).write_text('rmdir')
os.rmdir(sys.argv[1])
""" % str(invoked))
    path = tmp_path / "lock ' $(touch SHOULD_NOT_RUN);*"
    path.mkdir()
    if nonempty:
        (path / "owner").write_bytes(b"another transaction\n")

    def run(client, command):
        result = subprocess.run(["/bin/sh", "-c", command], text=True, capture_output=True,
                                cwd=str(tmp_path), env=dict(os.environ, PATH=str(commands)))
        return result.returncode, result.stdout, result.stderr

    monkeypatch.setattr(bundle.fw, "run", run)
    if nonempty:
        with pytest.raises(bundle.BundleError):
            bundle.SshRemote(object()).rmdir(str(path))
        assert (path / "owner").read_bytes() == b"another transaction\n"
    else:
        bundle.SshRemote(object()).rmdir(str(path))
        assert not path.exists()
    assert invoked.read_text() == ("rmdir" if native else "find")
    assert not (tmp_path / "SHOULD_NOT_RUN").exists()


@pytest.mark.parametrize("broken", (False, True), ids=("directory-target", "missing-target"))
def test_find_cleanup_does_not_unlink_symlinks(monkeypatch, tmp_path, broken):
    commands = tmp_path / "bin"
    commands.mkdir()
    _utility(commands / "find", """import os, sys
assert sys.argv[2:] == ['-prune', '-type', 'd', '-remove!']
if os.path.isdir(sys.argv[1]) and not os.path.islink(sys.argv[1]):
    os.rmdir(sys.argv[1])
""")
    real = tmp_path / "real"
    if not broken:
        real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)

    def run(client, command):
        result = subprocess.run(["/bin/sh", "-c", command], text=True, capture_output=True,
                                env=dict(os.environ, PATH=str(commands)))
        return result.returncode, result.stdout, result.stderr

    monkeypatch.setattr(bundle.fw, "run", run)
    with pytest.raises(bundle.BundleError):
        bundle.SshRemote(object()).rmdir(str(link))
    assert link.is_symlink()
    assert real.is_dir() == (not broken)
