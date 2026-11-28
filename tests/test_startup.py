# SPDX-License-Identifier: Apache-2.0
from contextlib import nullcontext
import fcntl
import os
from pathlib import Path
import re
import shlex
import subprocess
from unittest.mock import Mock

import pytest

from evocode import cli, fw, startup


def test_dry_run_is_offline(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(startup, "read_assets", lambda *_: {startup.AVI: b"avi", startup.PNG: b"png"})
    connect = Mock(side_effect=AssertionError("dry-run tried to connect"))
    monkeypatch.setattr(fw, "connect", connect)
    monkeypatch.setattr(cli, "Hsfz", connect)
    journal = tmp_path / "startup"
    assert cli.main(["startup", "install", "--host", "nbt.invalid", "--avi", "clip.avi", "--png", "still.png",
                     "--state-dir", str(journal)]) == 0
    assert not journal.exists()
    assert "DRY RUN" in capsys.readouterr().out
    connect.assert_not_called()


def test_omap_wrapper_passes_stdin_and_quotes_remote_command():
    client = Mock()
    command = """cat > '/tmp/probe with spaces'"""
    startup.StartupRemote(client).client.exec_command(command, timeout=12)
    line, = client.exec_command.call_args.args
    assert shlex.split(line) == ["on", "-f", "/net/hu-omap/", "/bin/sh", "-c", command]
    assert client.exec_command.call_args.kwargs == {"timeout": 12}


def test_commit_checks_vin_before_ssh(monkeypatch, tmp_path):
    monkeypatch.setattr(startup, "read_assets", lambda *_: {startup.AVI: b"avi", startup.PNG: b"png"})
    monkeypatch.setenv("NBTEVO_OWN_VIN", "owner-car")
    monkeypatch.setattr(cli, "Hsfz", lambda _: nullcontext(object()))
    monkeypatch.setattr(cli, "Uds", lambda *_: Mock(read_vin=lambda: "different-car"))
    connect = Mock()
    monkeypatch.setattr(fw, "connect", connect)
    journal = tmp_path / "startup"
    assert cli.main(["startup", "install", "--host", "nbt.invalid", "--diag-host", "fem.invalid",
                     "--avi", "clip.avi", "--png", "still.png", "--state-dir", str(journal), "--commit"]) == 2
    connect.assert_not_called()
    assert not journal.exists()


@pytest.mark.parametrize("fail_install", (False, True))
def test_install_and_rollback_from_original_factory_links(monkeypatch, tmp_path, fail_install, capsys):
    remote_root = tmp_path / "head"

    def local(path):
        if path.startswith(startup.IMAGES + "/"):
            path = startup.MOUNT + path
        return remote_root / path.lstrip("/")

    mount = dict(writable=False)
    mutations = []
    assets = {startup.AVI: b"new AVI", startup.PNG: b"new PNG"}
    originals = {path: ("factory " + Path(path).name).encode() for path in assets}
    for folder in ("/tmp", "/var/opt", "/opt/sys/etc"):
        local(folder).mkdir(parents=True)
    local("/opt/sys/etc/nbt_version.txt").write_text(startup.VERSION)
    for path, content in originals.items():
        factory = local(startup.MOUNT + "/repository/istep" + path[len(startup.MOUNT):])
        factory.parent.mkdir(parents=True, exist_ok=True)
        factory.write_bytes(content)
        factory.chmod(0o664)
        local(path).parent.mkdir(parents=True, exist_ok=True)
        os.link(factory, local(path))

    def run(_client, command):
        if command == "mount":
            return 0, "device on /fs/sda0 type qnx6 (ro)\n", ""
        if command == "test -w /fs/sda0":
            return int(not mount["writable"]), "", ""
        if command.startswith("mount -u -o "):
            mount["writable"] = shlex.split(command)[3] == "rw"
            mutations.append("rw" if mount["writable"] else "ro")
            return 0, "", ""
        if command.startswith("mv "):
            assert mount["writable"]
            source, destination = shlex.split(command)[1:]
            mutations.append(destination)
            if fail_install and destination == startup.PNG and source.endswith(".new"):
                return 1, "", "injected second rename failure"
        if command == "rm " + startup.LOCK + "/owner":
            assert not mount["writable"]
        mapped = re.sub(r"/(?:fs|var|tmp|opt)/[^\s;]+", lambda match: str(local(match.group())), command)
        result = subprocess.run(["/bin/sh", "-c", mapped], capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def put(_client, data, path):
        if path.startswith(startup.MOUNT + "/"):
            assert mount["writable"]
        local(path).write_bytes(data)

    uds = Mock()
    startup_page, display_page = bytearray(63), bytearray(70)
    startup_page[62], display_page[69] = 0x0C, 2
    uds.read_did.side_effect = {0x3001: startup_page, 0x3005: display_page}.__getitem__
    uds.read_vin.return_value = "test-car"
    monkeypatch.setenv("NBTEVO_OWN_VIN", "test-car")
    monkeypatch.setattr(cli, "Hsfz", lambda _host: nullcontext(object()))
    monkeypatch.setattr(cli, "Uds", lambda *_: uds)
    monkeypatch.setattr(fw, "connect", Mock(return_value=nullcontext(object())))
    monkeypatch.setattr(fw, "run", run)
    monkeypatch.setattr(fw, "put", put)
    monkeypatch.setattr(fw, "get", lambda _client, path: local(path).read_bytes())
    monkeypatch.setattr(startup, "read_assets", lambda *_: assets)

    journal = tmp_path / "startup"
    options = ["--host", "nbt.invalid", "--diag-host", "fem.invalid", "--state-dir", str(journal)]
    install = ["startup", "install", "--avi", "clip.avi", "--png", "still.png", *options, "--commit"]
    assert cli.main(install) == (2 if fail_install else 0), capsys.readouterr()
    if not fail_install:
        assert {path: local(path).read_bytes() for path in assets} == assets
        count = len(mutations)
        assert cli.main(["startup", "rollback", *options]) == 0
        assert len(mutations) == count
        # A rollback that cannot acquire the local journal must not remount
        # a filesystem while the current transaction owns it.
        local(startup.LOCK).mkdir()
        local(startup.LOCK + "/owner").write_text(journal.name + "\n")
        mount["writable"] = True
        with (journal / ".lock").open("a+b") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert cli.main(["startup", "rollback", *options, "--commit"]) == 2
            assert mount["writable"] and len(mutations) == count
        assert cli.main(["startup", "rollback", *options, "--commit"]) == 0, capsys.readouterr()
    assert {path: local(path).read_bytes() for path in assets} == originals
    for path, original in originals.items():
        assert local(startup.MOUNT + "/repository/istep" + path[len(startup.MOUNT):]).read_bytes() == original
    assert mutations[0] == "rw" and mutations[-1] == "ro"
    assert not mount["writable"] and not local(startup.LOCK).exists()
