# SPDX-License-Identifier: Apache-2.0
"""Filesystem-bundle recovery tests; no SSH, hardware, or credentials are used."""
import copy
import json
from pathlib import PurePosixPath
import shlex

import pytest

from evocode import fw_bundle as bundle


ROOT = "/var/opt/test-plugin"
BACKUPS = "/var/opt/bundle-backups"
LOCK = "/var/opt/carplay-advanced.lock"
TARGETS = tuple(ROOT + "/lib%d.so" % index for index in range(6))
PROTECTED = (
    ROOT + "/boot.sh",
    "/opt/aa/nbt-aad",
    "/opt/aa/nbt-aad.env",
    "/opt/hmi/ID5/data/ro/Plugins/NbtAad/libNbtAad.so",
    "/var/opt/hmi/data/rw/carplaymenu/cluster",
)


class FakeRemote:
    """A small inode-like filesystem, including failures after an applied RPC."""

    def __init__(self):
        self.files = {}
        self.dirs = {"/"}
        self.calls = []
        self.faults = []
        self.renames = []
        self.on_rename = None
        self.online = True

    def parents(self, path):
        current = PurePosixPath(path).parent
        while str(current) != "/":
            self.dirs.add(str(current))
            current = current.parent

    def add_file(self, path, data, **metadata):
        self.parents(path)
        self.files[path] = dict(type="file", mode=0o644, uid=0, gid=0,
                                nlink=1, data=bytes(data))
        self.files[path].update(metadata)

    def symlink(self, path, target):
        self.parents(path)
        self.files[path] = dict(type="symlink", mode=0o777, uid=0, gid=0,
                                nlink=1, data=target.encode())

    def fail(self, operation, path, *, after=False, error=None):
        self.faults.append(dict(operation=operation, path=path,
                                after=after, error=error or OSError("injected RPC failure")))

    def _fault(self, operation, path, after):
        for index, fault in enumerate(self.faults):
            if (fault["operation"], fault["path"], fault["after"]) == (operation, path, after):
                self.faults.pop(index)
                raise fault["error"]

    def _begin(self, operation, path):
        self.calls.append((operation, path))
        if not self.online:
            raise OSError("connection lost")
        self._fault(operation, path, False)

    def _end(self, operation, path):
        self._fault(operation, path, True)

    def read(self, path):
        self._begin("read", path)
        if path not in self.files:
            raise FileNotFoundError(path)
        entry = self.files[path]
        if entry["type"] == "symlink":
            data = self.read(entry["data"].decode())
        else:
            data = entry["data"]
        self._end("read", path)
        return data

    def write(self, path, data):
        self._begin("write", path)
        if str(PurePosixPath(path).parent) not in self.dirs:
            raise FileNotFoundError(path)
        if path in self.files and self.files[path]["type"] == "symlink":
            self.write(self.files[path]["data"].decode(), data)
        elif path in self.files:
            self.files[path]["data"] = bytes(data)
        else:
            self.add_file(path, data)
        self._end("write", path)

    def metadata(self, path):
        self._begin("metadata", path)
        if path in self.dirs:
            result = dict(type="directory", mode=0o755, uid=0, gid=0, size=0, nlink=1)
        elif path in self.files:
            result = {key: value for key, value in self.files[path].items() if key != "data"}
            result["size"] = len(self.files[path]["data"])
        else:
            raise FileNotFoundError(path)
        self._end("metadata", path)
        return result

    def exists(self, path):
        self._begin("exists", path)
        result = path in self.dirs or path in self.files
        self._end("exists", path)
        return result

    def mkdir(self, path):
        self._begin("mkdir", path)
        if path in self.dirs or path in self.files:
            raise FileExistsError(path)
        if str(PurePosixPath(path).parent) not in self.dirs:
            raise FileNotFoundError(path)
        self.dirs.add(path)
        self._end("mkdir", path)

    def set_metadata(self, path, metadata):
        self._begin("set_metadata", path)
        for key in ("mode", "uid", "gid"):
            self.files[path][key] = metadata[key]
        self._end("set_metadata", path)

    def rename(self, source, target):
        self._begin("rename", target)
        if self.on_rename:
            self.on_rename(source, target)
        entry = self.files.pop(source)
        self.files[target] = entry
        self.renames.append((source, target, copy.deepcopy(entry)))
        self._end("rename", target)

    def remove(self, path):
        self._begin("remove", path)
        del self.files[path]
        self._end("remove", path)

    def rmdir(self, path):
        self._begin("rmdir", path)
        if any(str(PurePosixPath(item).parent) == path for item in self.files):
            raise OSError("directory not empty")
        if any(str(PurePosixPath(item).parent) == path for item in self.dirs if item != path):
            raise OSError("directory not empty")
        self.dirs.remove(path)
        self._end("rmdir", path)


@pytest.fixture
def transaction(tmp_path):
    remote = FakeRemote()
    for index, path in enumerate(TARGETS):
        remote.add_file(path, ("old library %d" % index).encode())
        remote.files[path].update(mode=(0o644, 0o755, 0o640, 0o750, 0o600, 0o700)[index],
                                  uid=(0, 1, 20, 0, 101, 0)[index],
                                  gid=(0, 20, 20, 50, 101, 0)[index])
    for path in PROTECTED:
        remote.add_file(path, b"untouched protected file")
    remote.dirs.add(BACKUPS)
    return dict(remote=remote, state=tmp_path / "transaction-1",
                before=copy.deepcopy(remote.files),
                payloads={path: ("new library %d" % index).encode()
                          for index, path in enumerate(TARGETS)})


def install(transaction):
    return bundle.install(transaction["remote"], transaction["payloads"],
                          transaction["state"], backup_root=BACKUPS, lock_path=LOCK)


def intent(transaction):
    return json.loads((transaction["state"] / "intent.json").read_text())


def assert_originals(transaction):
    remote = transaction["remote"]
    for path in TARGETS:
        assert remote.files[path] == transaction["before"][path], path


def assert_candidates(transaction):
    remote = transaction["remote"]
    for path in TARGETS:
        expected = dict(transaction["before"][path], data=transaction["payloads"][path])
        assert remote.files[path] == expected, path


def assert_protected(transaction):
    remote = transaction["remote"]
    for path in PROTECTED:
        assert remote.files[path] == transaction["before"][path], path
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    assert not [(operation, path) for operation, path in remote.calls
                if operation in mutators and path in PROTECTED]


def recovery_state(transaction, *, state="recovery_required", identifier=None):
    directory = transaction["state"]
    directory.mkdir(parents=True, exist_ok=True)
    value = dict(id=identifier or directory.name, state=state, error="interrupted lock operation")
    (directory / "state.json").write_text(json.dumps(value))


def test_backups_and_all_stages_verified_before_first_switch(transaction):
    remote = transaction["remote"]
    switched = []

    def before_rename(source, target):
        if target not in TARGETS:
            return
        manifest = intent(transaction)
        for entry in manifest["entries"]:
            old = transaction["before"][entry["path"]]["data"]
            assert (transaction["state"] / entry["local_backup"]).read_bytes() == old
            assert remote.files[entry["backup"]]["data"] == old
            assert ("read", entry["backup"]) in remote.calls
            if not switched:
                staged = remote.files[entry["stage"]]
                assert staged["data"] == transaction["payloads"][entry["path"]]
                assert ("read", entry["stage"]) in remote.calls
                assert {key: staged[key] for key in ("mode", "uid", "gid")} == {
                    key: entry["metadata"][key] for key in ("mode", "uid", "gid")}
        assert remote.files[manifest["backup_dir"] + "/intent.json"]["data"] == (
            transaction["state"] / "intent.json").read_bytes()
        switched.append(target)

    remote.on_rename = before_rename
    assert install(transaction)["state"] == "installed"
    assert switched == list(TARGETS)
    assert_candidates(transaction)
    assert_protected(transaction)
    assert not remote.exists(LOCK)


@pytest.mark.parametrize("position", range(6))
@pytest.mark.parametrize("after", (False, True), ids=("before", "lost-ack"))
def test_failed_switch_restores_all_six_even_with_lost_ack(transaction, position, after):
    remote = transaction["remote"]
    remote.fail("rename", TARGETS[position], after=after)
    with pytest.raises(Exception):
        install(transaction)
    assert_originals(transaction)
    assert_protected(transaction)
    manifest = intent(transaction)
    for entry in manifest["entries"]:
        assert remote.read(entry["backup"]) == transaction["before"][entry["path"]]["data"]
    assert not remote.exists(LOCK)


def test_same_size_corrupt_stage_cannot_become_active(transaction):
    remote = transaction["remote"]
    original_write = remote.write
    stages = {bundle.stage_paths(path, transaction["state"].name)[0] for path in TARGETS}

    def corrupt_stage(path, data):
        original_write(path, data)
        if path in stages:
            remote.files[path]["data"] = b"x" * len(data)

    remote.write = corrupt_stage
    with pytest.raises(Exception):
        install(transaction)
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert_protected(transaction)


def test_stage_metadata_failure_happens_before_any_active_switch(transaction):
    remote = transaction["remote"]
    stage = bundle.stage_paths(TARGETS[3], transaction["state"].name)[0]
    remote.fail("set_metadata", stage)
    with pytest.raises(Exception):
        install(transaction)
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]


@pytest.mark.parametrize("where", ("backup", "stage"))
@pytest.mark.parametrize("after", (False, True), ids=("before", "lost-ack"))
def test_failed_put_before_switch_leaves_all_originals(transaction, where, after):
    remote = transaction["remote"]
    original_write = remote.write
    armed = []

    def fail_one_put(path, data):
        matches = path.startswith(BACKUPS + "/") and path.endswith("05.bin")
        if where == "stage":
            matches = path == bundle.stage_paths(TARGETS[-1], transaction["state"].name)[0]
        if matches and not armed:
            armed.append(path)
            remote.fail("write", path, after=after)
        original_write(path, data)

    remote.write = fail_one_put
    with pytest.raises(Exception):
        install(transaction)
    assert armed, "the test must exercise the intended transfer"
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert_protected(transaction)


def test_local_backup_disk_failure_prevents_any_active_switch(transaction, monkeypatch):
    original_open = bundle.os.open
    last_backup = transaction["state"] / "before/05.bin"

    def disk_full(path, *args, **kwargs):
        if str(path) == str(last_backup):
            raise OSError("local backup disk full")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(bundle.os, "open", disk_full)
    with pytest.raises(OSError, match="disk full"):
        install(transaction)
    assert_originals(transaction)
    assert not (transaction["state"] / "intent.json").exists()
    assert not [item for item in transaction["remote"].renames if item[1] in TARGETS]
    assert not transaction["remote"].exists(LOCK)
    assert_protected(transaction)


def test_failed_directory_cleanup_probe_prevents_any_active_switch(transaction):
    remote = transaction["remote"]
    probe = BACKUPS + "/" + transaction["state"].name + "/.rmdir-check"
    remote.fail("rmdir", probe)
    with pytest.raises(OSError):
        install(transaction)
    assert ("rmdir", probe) in remote.calls
    assert probe in remote.dirs
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert not [(operation, path) for operation, path in remote.calls
                if operation == "write" and (path.endswith(".new") or path.endswith(".restore"))]
    assert not remote.exists(LOCK)
    recorded = json.loads((transaction["state"] / "state.json").read_text())
    assert recorded["state"] == "rolled_back"
    assert recorded["id"] == transaction["state"].name
    assert_protected(transaction)


@pytest.mark.parametrize("change", ("bytes", "symlink", "mode"))
def test_install_checks_for_external_change_after_staging(transaction, change):
    remote = transaction["remote"]
    original_read = remote.read
    changed = []
    final_stage = bundle.stage_paths(TARGETS[-1], transaction["state"].name)[0]
    path = TARGETS[0]

    def change_after_staging(name):
        result = original_read(name)
        if name == final_stage and not changed:
            if change == "bytes":
                remote.files[path]["data"] = b"external update after backup"
            elif change == "symlink":
                remote.symlink(path, PROTECTED[1])
            else:
                remote.files[path]["mode"] = 0o777
            changed.append(copy.deepcopy(remote.files[path]))
        return result

    remote.read = change_after_staging
    with pytest.raises(bundle.ConflictError):
        install(transaction)
    assert changed
    assert remote.files[path] == changed[0]
    assert not [item for item in remote.renames if item[1] == path]
    assert_protected(transaction)


@pytest.mark.parametrize("action", ("install", "rollback"))
@pytest.mark.parametrize("change", ("bytes", "mode", "symlink"))
def test_stage_tampered_after_verification_never_becomes_active(transaction, action, change):
    remote = transaction["remote"]
    if action == "rollback":
        install(transaction)
        remote.renames.clear()
    index = 0 if action == "install" else 1
    first_stage = bundle.stage_paths(TARGETS[0], transaction["state"].name)[index]
    final_stage = bundle.stage_paths(TARGETS[-1], transaction["state"].name)[index]
    original_read = remote.read
    changed = []

    def tamper_earlier_stage(path):
        result = original_read(path)
        if path == final_stage and not changed:
            if change == "bytes":
                remote.files[first_stage]["data"] = b"x" * len(remote.files[first_stage]["data"])
            elif change == "mode":
                remote.files[first_stage]["mode"] = 0o777
            else:
                remote.symlink(first_stage, PROTECTED[1])
            changed.append(first_stage)
        return result

    remote.read = tamper_earlier_stage
    with pytest.raises(bundle.BundleError):
        if action == "install":
            install(transaction)
        else:
            bundle.rollback(remote, transaction["state"])
    assert changed
    assert not [item for item in remote.renames if item[1] in TARGETS]
    if action == "install":
        assert_originals(transaction)
    else:
        assert_candidates(transaction)
    assert_protected(transaction)


@pytest.mark.parametrize("which", ("local", "remote"))
@pytest.mark.parametrize("damage", ("corrupt", "missing"))
def test_rollback_uses_other_verified_backup_when_one_copy_is_unavailable(transaction, which, damage):
    install(transaction)
    manifest = intent(transaction)
    entry = manifest["entries"][2]
    if which == "local":
        local = transaction["state"] / entry["local_backup"]
        if damage == "corrupt":
            local.chmod(0o600)
            local.write_bytes(b"corrupt")
        else:
            local.unlink()
    else:
        if damage == "corrupt":
            transaction["remote"].files[entry["backup"]]["data"] = b"corrupt"
        else:
            del transaction["remote"].files[entry["backup"]]
    assert bundle.rollback(transaction["remote"], transaction["state"])["state"] == "rolled_back"
    assert_originals(transaction)
    assert_protected(transaction)


def test_invalid_last_backup_aborts_entire_rollback_before_first_switch(transaction):
    install(transaction)
    entry = intent(transaction)["entries"][-1]
    local = transaction["state"] / entry["local_backup"]
    local.chmod(0o600)
    local.write_bytes(b"bad local backup")
    remote = transaction["remote"]
    remote.files[entry["backup"]]["data"] = b"bad remote backup"
    remote.renames.clear()
    with pytest.raises(Exception):
        bundle.rollback(remote, transaction["state"])
    assert_candidates(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]


@pytest.mark.parametrize("after", (False, True), ids=("before", "lost-ack"))
def test_partial_rollback_can_resume_without_resnapshotting(transaction, after):
    install(transaction)
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    remote = transaction["remote"]
    remote.fail("rename", TARGETS[3], after=after)
    with pytest.raises(Exception):
        bundle.rollback(remote, transaction["state"])
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert_originals(transaction)
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    count = len(remote.renames)
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert len(remote.renames) == count
    assert_protected(transaction)


def test_install_rerun_keeps_fresh_original_backup_immutable(transaction):
    install(transaction)
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    manifest = intent(transaction)
    local_originals = {entry["local_backup"]: (transaction["state"] / entry["local_backup"]).read_bytes()
                       for entry in manifest["entries"]}
    count = len(transaction["remote"].renames)
    install(transaction)
    assert len(transaction["remote"].renames) == count
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    assert_candidates(transaction)
    assert bundle.status(transaction["remote"], transaction["state"])["state"] == "new"
    for path, data in local_originals.items():
        assert (transaction["state"] / path).read_bytes() == data


def test_installed_rerun_rechecks_that_rollback_is_still_possible(transaction):
    install(transaction)
    remote = transaction["remote"]
    entry = intent(transaction)["entries"][-1]
    local = transaction["state"] / entry["local_backup"]
    local.chmod(0o600)
    local.write_bytes(b"damaged local original")
    remote.files[entry["backup"]]["data"] = b"damaged remote original"
    remote.renames.clear()
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert_candidates(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert remote.read(LOCK + "/owner") == (transaction["state"].name + "\n").encode()
    assert json.loads((transaction["state"] / "state.json").read_text())["state"] == "recovery_required"
    assert_protected(transaction)


@pytest.mark.parametrize("action", ("install", "rollback"))
@pytest.mark.parametrize("partial", (b"", b"ab"), ids=("empty", "partial"))
def test_truncated_owned_stage_can_be_rewritten_on_retry(transaction, action, partial):
    remote = transaction["remote"]
    if action == "rollback":
        install(transaction)
    remote.renames.clear()
    original_write = remote.write
    index = 0 if action == "install" else 1
    interrupted = bundle.stage_paths(TARGETS[3], transaction["state"].name)[index]
    failed = []

    def interrupted_upload(path, data):
        if path == interrupted and not failed:
            failed.append(path)
            original_write(path, partial)
            raise OSError("upload interrupted after truncation")
        original_write(path, data)

    remote.write = interrupted_upload
    with pytest.raises((OSError, bundle.BundleError)):
        if action == "install":
            install(transaction)
        else:
            bundle.rollback(remote, transaction["state"])
    assert remote.files[interrupted]["data"] == partial
    assert not [item for item in remote.renames if item[1] in TARGETS]
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    if action == "install":
        assert_originals(transaction)
        assert install(transaction)["state"] == "installed"
        assert_candidates(transaction)
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    assert_originals(transaction)
    assert_protected(transaction)


def test_existing_transaction_cannot_be_reused_for_different_payload(transaction):
    install(transaction)
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    original_payload = dict(transaction["payloads"])
    transaction["payloads"][TARGETS[0]] = b"different candidate"
    with pytest.raises(bundle.BundleError):
        install(transaction)
    transaction["payloads"] = original_payload
    assert_candidates(transaction)
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    assert_protected(transaction)


def test_status_is_read_only_and_reports_metadata_conflict(transaction):
    install(transaction)
    remote = transaction["remote"]
    remote.files[TARGETS[2]]["mode"] = 0o777
    start = len(remote.calls)
    result = bundle.status(remote, transaction["state"])
    assert result["state"] == "conflict"
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    assert not [(operation, path) for operation, path in remote.calls[start:]
                if operation in mutators]


def test_bundle_can_include_an_unchanged_member(transaction):
    transaction["payloads"][TARGETS[2]] = transaction["before"][TARGETS[2]]["data"]
    install(transaction)
    assert_candidates(transaction)
    assert bundle.status(transaction["remote"], transaction["state"])["state"] == "new"
    count = len(transaction["remote"].renames)
    install(transaction)
    assert len(transaction["remote"].renames) == count
    bundle.rollback(transaction["remote"], transaction["state"])
    assert_originals(transaction)
    assert bundle.status(transaction["remote"], transaction["state"])["state"] == "old"


def test_malformed_remote_metadata_fails_closed(transaction):
    remote = transaction["remote"]
    original_metadata = remote.metadata

    def wrong_type(path):
        result = original_metadata(path)
        if path == TARGETS[0]:
            result["size"] = "12"
        return result

    remote.metadata = wrong_type
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]


@pytest.mark.parametrize("change", ("bytes", "symlink", "mode", "uid", "gid"))
def test_rollback_never_clobbers_external_changes(transaction, change):
    install(transaction)
    remote = transaction["remote"]
    path = TARGETS[4]
    if change == "bytes":
        remote.files[path]["data"] = b"someone else's replacement"
    elif change == "symlink":
        remote.symlink(path, PROTECTED[1])
    else:
        remote.files[path][change] += 1
    foreign = copy.deepcopy(remote.files[path])
    remote.renames.clear()
    with pytest.raises(bundle.ConflictError):
        bundle.rollback(remote, transaction["state"])
    assert remote.files[path] == foreign
    assert not [item for item in remote.renames if item[1] == path]
    assert_protected(transaction)


def test_shared_foreign_lock_is_not_removed_or_taken_over(transaction):
    remote = transaction["remote"]
    remote.mkdir(LOCK)
    remote.add_file(LOCK + "/owner", b"another-transaction\n")
    calls_before = len(remote.calls)
    with pytest.raises(bundle.ConflictError):
        install(transaction)
    assert_originals(transaction)
    assert remote.read(LOCK + "/owner") == b"another-transaction\n"
    mutators = {"write", "set_metadata", "rename", "remove", "rmdir"}
    assert not [(operation, path) for operation, path in remote.calls[calls_before:]
                if operation in mutators]


@pytest.mark.parametrize("path", (LOCK, BACKUPS, BACKUPS + "/transaction-1"))
def test_transaction_directory_leaves_cannot_be_symlinks(transaction, path):
    remote = transaction["remote"]
    remote.dirs.discard(path)
    remote.symlink(path, "/opt/aa")
    foreign = copy.deepcopy(remote.files[path])
    with pytest.raises(bundle.ConflictError):
        install(transaction)
    assert remote.files[path] == foreign
    assert_originals(transaction)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert_protected(transaction)


def test_target_immediate_parent_cannot_be_symlink(transaction):
    remote = transaction["remote"]
    remote.dirs.remove(ROOT)
    remote.symlink(ROOT, "/opt/aa")
    with pytest.raises(bundle.ConflictError):
        install(transaction)
    assert_originals(transaction)
    mutators = {"write", "set_metadata", "rename", "remove"}
    assert not [(operation, path) for operation, path in remote.calls
                if operation in mutators and (path == ROOT or path.startswith(ROOT + "/"))]
    assert_protected(transaction)


@pytest.mark.parametrize("change", ("symlink", "hardlink", "missing"))
def test_unsafe_originals_are_rejected_before_any_active_switch(transaction, change):
    remote = transaction["remote"]
    path = TARGETS[2]
    if change == "symlink":
        remote.symlink(path, PROTECTED[1])
    elif change == "hardlink":
        remote.files[path]["nlink"] = 2
    else:
        del remote.files[path]
    before = copy.deepcopy(remote.files)
    with pytest.raises(Exception):
        install(transaction)
    for active in TARGETS:
        assert remote.files.get(active) == before.get(active)
    assert not [item for item in remote.renames if item[1] in TARGETS]
    assert_protected(transaction)


@pytest.mark.parametrize("payloads", (
    {}, {TARGETS[0]: b""}, {"relative/library.so": b"new"},
    {ROOT + "/../other/library.so": b"new"},
))
def test_invalid_bundle_inputs_fail_before_remote_operations(transaction, payloads):
    transaction["payloads"] = payloads
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert not transaction["remote"].calls


@pytest.mark.parametrize("extra_path", (
    bundle.stage_paths(TARGETS[0], "transaction-1")[0],
    LOCK + "/owner",
    BACKUPS + "/transaction-1/00.bin",
))
def test_bundle_targets_cannot_overlap_transaction_artifacts(transaction, extra_path):
    transaction["payloads"][extra_path] = b"new"
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert not transaction["remote"].calls


def test_stage_names_stay_within_qnx4_limit_and_depend_on_target_and_transaction():
    path = ROOT + "/" + "l" * 45 + ".so"
    transaction_id = "t" * 48
    stages = bundle.stage_paths(path, transaction_id)
    assert stages == bundle.stage_paths(path, transaction_id)
    assert {PurePosixPath(stage).parent for stage in stages} == {PurePosixPath(path).parent}
    assert all(len(PurePosixPath(stage).name.encode()) <= 48 for stage in stages)
    assert stages[0].endswith(".new") and stages[1].endswith(".restore")
    assert len(set(stages + bundle.stage_paths(path, "u" * 48)
                   + bundle.stage_paths(ROOT + "/different.so", transaction_id))) == 6
    assert all(PurePosixPath(stage).parent == PurePosixPath("/")
               for stage in bundle.stage_paths("/library.so", transaction_id))


def test_qnx4_maximum_target_basename_and_transaction_id_can_install_and_rollback(tmp_path):
    remote = FakeRemote()
    path = ROOT + "/" + "l" * 45 + ".so"
    remote.add_file(path, b"old contents", mode=0o755)
    before = copy.deepcopy(remote.files[path])
    remote.dirs.add(BACKUPS)
    directory = tmp_path / ("t" * 48)
    original_write, original_mkdir = remote.write, remote.mkdir

    def bounded_write(name, data):
        assert len(PurePosixPath(name).name.encode()) <= 48, name
        original_write(name, data)

    def bounded_mkdir(name):
        assert len(PurePosixPath(name).name.encode()) <= 48, name
        original_mkdir(name)

    remote.write, remote.mkdir = bounded_write, bounded_mkdir
    assert bundle.install(remote, {path: b"new contents"}, directory,
                          backup_root=BACKUPS, lock_path=LOCK)["state"] == "installed"
    assert remote.read(path) == b"new contents"
    entry = json.loads((directory / "intent.json").read_text())["entries"][0]
    assert (entry["stage"], entry["restore_stage"]) == bundle.stage_paths(path, directory.name)
    assert bundle.rollback(remote, directory)["state"] == "rolled_back"
    assert remote.files[path] == before


def test_transaction_id_over_qnx4_limit_is_rejected_before_remote_io(transaction):
    transaction["state"] = transaction["state"].parent / ("t" * 49)
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert transaction["remote"].calls == []
    assert not transaction["state"].exists()


@pytest.mark.parametrize("field", ("backup", "local_backup", "stage", "restore_stage"))
def test_altered_intent_cannot_redirect_rollback_writes(transaction, field):
    install(transaction)
    manifest = intent(transaction)
    manifest["entries"][0][field] = PROTECTED[1]
    path = transaction["state"] / "intent.json"
    path.chmod(0o600)
    path.write_text(json.dumps(manifest))
    remote = transaction["remote"]
    start = len(remote.calls)
    with pytest.raises(bundle.ConflictError):
        bundle.rollback(remote, transaction["state"])
    assert remote.calls[start:] == []
    assert_candidates(transaction)
    assert_protected(transaction)


@pytest.mark.parametrize("action", ("install", "rollback"))
def test_process_crash_after_switch_can_be_recovered_from_same_intent(transaction, action):
    class SimulatedProcessExit(BaseException):
        pass

    remote = transaction["remote"]
    if action == "rollback":
        install(transaction)
    remote.fail("rename", TARGETS[3], after=True, error=SimulatedProcessExit())
    with pytest.raises(SimulatedProcessExit):
        if action == "install":
            install(transaction)
        else:
            bundle.rollback(remote, transaction["state"])
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    result = bundle.status(remote, transaction["state"])
    assert result["state"] == "mixed"
    assert result["lock"] == "owned"
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    assert_originals(transaction)
    assert_protected(transaction)


def test_persistent_disconnect_keeps_lock_and_recovers_after_reconnect(transaction):
    remote = transaction["remote"]
    original_rename = remote.rename

    def disconnect_after_switch(source, target):
        original_rename(source, target)
        if target == TARGETS[2]:
            remote.online = False
            raise OSError("rename applied, then connection lost")

    remote.rename = disconnect_after_switch
    with pytest.raises(bundle.RecoveryRequired):
        install(transaction)
    assert json.loads((transaction["state"] / "state.json").read_text())["state"] == "recovery_required"
    assert LOCK in remote.dirs
    assert remote.files[LOCK + "/owner"]["data"] == (transaction["state"].name + "\n").encode()
    for index, path in enumerate(TARGETS):
        assert remote.files[path]["data"] == (
            transaction["payloads"][path] if index < 3 else transaction["before"][path]["data"])
    manifest_bytes = (transaction["state"] / "intent.json").read_bytes()
    remote.rename = original_rename
    remote.online = True
    assert bundle.status(remote, transaction["state"])["state"] == "mixed"
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert (transaction["state"] / "intent.json").read_bytes() == manifest_bytes
    assert_originals(transaction)
    assert not remote.exists(LOCK)
    assert_protected(transaction)


def test_lost_mkdir_ack_requires_explicit_empty_lock_recovery_before_install(transaction):
    remote = transaction["remote"]
    remote.fail("mkdir", LOCK, after=True)
    with pytest.raises(OSError):
        install(transaction)
    assert LOCK in remote.dirs
    assert LOCK + "/owner" not in remote.files
    assert not (transaction["state"] / "intent.json").exists()
    assert_originals(transaction)
    with pytest.raises(bundle.ConflictError):
        install(transaction)
    assert LOCK in remote.dirs
    start = len(remote.calls)
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    assert [(operation, path) for operation, path in remote.calls[start:] if operation in mutators] == [
        ("rmdir", LOCK)]
    assert not remote.exists(LOCK)
    assert install(transaction)["state"] == "installed"
    assert_candidates(transaction)
    bundle.rollback(remote, transaction["state"])
    assert_originals(transaction)
    assert_protected(transaction)


@pytest.mark.parametrize("after", (False, True), ids=("before-rmdir", "lost-rmdir-ack"))
def test_interrupted_lock_release_can_be_explicitly_recovered_then_rolled_back(transaction, after):
    remote = transaction["remote"]
    remote.fail("rmdir", LOCK, after=after)
    with pytest.raises(bundle.BundleError):
        install(transaction)
    assert_candidates(transaction)
    assert (LOCK in remote.dirs) == (not after)
    assert LOCK + "/owner" not in remote.files
    if not after:
        with pytest.raises(bundle.ConflictError):
            bundle.rollback(remote, transaction["state"])
    start = len(remote.calls)
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    changed = [(operation, path) for operation, path in remote.calls[start:] if operation in mutators]
    assert changed == ([] if after else [("rmdir", LOCK)])
    assert not remote.exists(LOCK)
    assert bundle.rollback(remote, transaction["state"])["state"] == "rolled_back"
    assert_originals(transaction)
    assert_protected(transaction)


@pytest.mark.parametrize("contents", (b"foreign-transaction\n", b"transaction-1\n", b""),
                         ids=("foreign-owner", "own-owner", "partial-owner"))
def test_explicit_empty_lock_recovery_never_removes_an_owner_file(transaction, contents):
    remote = transaction["remote"]
    remote.mkdir(LOCK)
    remote.add_file(LOCK + "/owner", contents)
    recovery_state(transaction)
    before = copy.deepcopy(remote.files)
    start = len(remote.calls)
    with pytest.raises(bundle.BundleError):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert remote.files == before
    assert LOCK in remote.dirs
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    assert [(operation, path) for operation, path in remote.calls[start:] if operation in mutators] == [
        ("rmdir", LOCK)]
    assert json.loads((transaction["state"] / "state.json").read_text())["state"] == "recovery_required"
    assert_protected(transaction)


def test_partial_owner_upload_is_preserved_for_inspection(transaction):
    remote = transaction["remote"]
    original_write = remote.write

    def truncate_owner(path, data):
        if path == LOCK + "/owner":
            original_write(path, b"")
            raise OSError("connection lost during owner upload")
        original_write(path, data)

    remote.write = truncate_owner
    with pytest.raises(OSError):
        install(transaction)
    assert remote.files[LOCK + "/owner"]["data"] == b""
    with pytest.raises(bundle.BundleError):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert remote.files[LOCK + "/owner"]["data"] == b""
    assert LOCK in remote.dirs
    assert_originals(transaction)
    assert_protected(transaction)


def test_missing_empty_lock_recovery_is_idempotent(transaction):
    recovery_state(transaction)
    remote = transaction["remote"]
    start = len(remote.calls)
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    mutators = {"write", "set_metadata", "rename", "remove", "mkdir", "rmdir"}
    assert not [(operation, path) for operation, path in remote.calls[start:] if operation in mutators]
    assert_originals(transaction)


@pytest.mark.parametrize("after", (False, True), ids=("before-rmdir", "lost-rmdir-ack"))
def test_explicit_empty_lock_recovery_itself_can_retry_an_interruption(transaction, after):
    recovery_state(transaction)
    remote = transaction["remote"]
    remote.mkdir(LOCK)
    remote.fail("rmdir", LOCK, after=after)
    with pytest.raises(bundle.RecoveryRequired):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert (LOCK in remote.dirs) == (not after)
    assert json.loads((transaction["state"] / "state.json").read_text())["state"] == "recovery_required"
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert LOCK not in remote.dirs
    assert_originals(transaction)


def test_completed_empty_lock_recovery_cannot_clear_a_new_lock(transaction):
    recovery_state(transaction)
    remote = transaction["remote"]
    remote.mkdir(LOCK)
    bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    remote.mkdir(LOCK)
    start = len(remote.calls)
    with pytest.raises(bundle.ConflictError):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert LOCK in remote.dirs
    assert ("rmdir", LOCK) not in remote.calls[start:]
    assert_originals(transaction)


def test_explicit_empty_lock_recovery_refuses_symlink(transaction):
    recovery_state(transaction)
    remote = transaction["remote"]
    remote.symlink(LOCK, BACKUPS)
    before = copy.deepcopy(remote.files[LOCK])
    start = len(remote.calls)
    with pytest.raises(bundle.ConflictError):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=LOCK)
    assert remote.files[LOCK] == before
    assert ("rmdir", LOCK) not in remote.calls[start:]
    assert_originals(transaction)


@pytest.mark.parametrize("journal", ("missing", "wrong-id", "failed-state", "invalid-json", "symlink"))
def test_explicit_empty_lock_recovery_requires_local_recovery_identity(transaction, journal):
    remote = transaction["remote"]
    remote.mkdir(LOCK)
    directory = transaction["state"]
    directory.mkdir(parents=True)
    if journal == "wrong-id":
        recovery_state(transaction, identifier="different-transaction")
    elif journal == "failed-state":
        recovery_state(transaction, state="failed")
    elif journal == "invalid-json":
        (directory / "state.json").write_text("not JSON")
    elif journal == "symlink":
        other = directory / "another-state.json"
        other.write_text(json.dumps(dict(id=directory.name, state="recovery_required")))
        (directory / "state.json").symlink_to(other)
    with pytest.raises(bundle.BundleError):
        bundle.recover_empty_lock(remote, directory, lock_path=LOCK)
    assert LOCK in remote.dirs
    assert ("rmdir", LOCK) not in remote.calls
    assert_originals(transaction)


def test_recovery_with_existing_intent_requires_its_lock_path(transaction):
    install(transaction)
    recovery_state(transaction)
    remote = transaction["remote"]
    other_lock = "/var/opt/another-empty-lock"
    remote.mkdir(other_lock)
    with pytest.raises(bundle.ConflictError):
        bundle.recover_empty_lock(remote, transaction["state"], lock_path=other_lock)
    assert other_lock in remote.dirs
    assert ("rmdir", other_lock) not in remote.calls
    assert_candidates(transaction)
    assert_protected(transaction)


@pytest.mark.parametrize("listing,expected", (
    ("-rwxr-xr-x  1 0 20 128328 Nov 23 14:32 /var/opt/library.so\n",
     dict(type="file", mode=0o755, nlink=1, uid=0, gid=20, size=128328)),
    ("-rw-r-----  1 101 50 13 Nov 23 2026 /var/opt/file with spaces\n",
     dict(type="file", mode=0o640, nlink=1, uid=101, gid=50, size=13)),
    ("-rwsr-Sr-t  1 0 0 8 Nov 23 14:32 /var/opt/special\n",
     dict(type="file", mode=0o7745, nlink=1, uid=0, gid=0, size=8)),
    ("lrwxrwxrwx  1 0 0 8 Nov 23 14:32 /var/opt/link -> /another\n",
     dict(type="symlink", mode=0o777, nlink=1, uid=0, gid=0, size=8)),
))
def test_ssh_metadata_reads_numeric_qnx_ls_fields(monkeypatch, listing, expected):
    monkeypatch.setattr(bundle.fw, "run", lambda client, command: (0, listing, ""))
    assert bundle.SshRemote(object()).metadata("/var/opt/library.so") == expected


@pytest.mark.parametrize("listing", (
    "garbage\n",
    "-rwxr-xr-x 1 root root 13 Nov 23 14:32 /var/opt/library.so\n",
    "-rwxr-xr-q 1 0 0 13 Nov 23 14:32 /var/opt/library.so\n",
))
def test_ssh_metadata_rejects_unrecognized_format(monkeypatch, listing):
    monkeypatch.setattr(bundle.fw, "run", lambda client, command: (0, listing, ""))
    with pytest.raises(bundle.BundleError):
        bundle.SshRemote(object()).metadata("/var/opt/library.so")


def test_ssh_adapter_reuses_binary_transport_and_quotes_mutation_paths(monkeypatch):
    client = object()
    calls = []
    commands = []
    path = "/var/opt/file ' $(touch SHOULD_NOT_RUN);*"
    data = bytes(range(256))

    def get(connection, name):
        assert connection is client
        calls.append(("get", name))
        return data

    def put(connection, contents, name):
        assert connection is client
        assert contents == data
        calls.append(("put", name))

    def run(connection, command):
        assert connection is client
        tokens = shlex.split(command)
        calls.append(("run", tokens))
        commands.append(command)
        if tokens[:2] == ["ls", "-ldn"]:
            return 0, "-rw------- 1 0 0 256 Nov 23 2026 " + path + "\n", ""
        return 0, "", ""

    monkeypatch.setattr(bundle.fw, "get", get)
    monkeypatch.setattr(bundle.fw, "put", put)
    monkeypatch.setattr(bundle.fw, "run", run)
    remote = bundle.SshRemote(client)
    assert remote.read(path) == data
    remote.write(path, data)
    remote.mkdir(path)
    remote.set_metadata(path, dict(uid=12, gid=34, mode=0o4751))
    remote.rename(path, path + ".new")
    remote.remove(path)
    remote.rmdir(path)
    assert calls[:-1] == [
        ("get", path), ("put", path),
        ("run", ["mkdir", path]),
        ("run", ["ls", "-ldn", path]),
        ("run", ["chown", "12:34", path]),
        ("run", ["chmod", "4751", path]),
        ("run", ["mv", path, path + ".new"]),
        ("run", ["rm", path]),
    ]
    shell = shlex.shlex(commands[-1], posix=True, punctuation_chars=True)
    shell.whitespace_split = True
    tokens = list(shell)
    assert tokens.count(path) == 4
    find = tokens.index("find")
    assert tokens[find:find + 6] == ["find", path, "-prune", "-type", "d", "-remove!"]
