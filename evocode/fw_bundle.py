# SPDX-License-Identifier: Apache-2.0
"""Recoverable file bundles over the existing filesystem-plane transport.

Callers own vehicle consent, identity checks and the destination allowlist. This
module never remounts a filesystem, restarts a service or reboots the unit. Each
rename is atomic; the complete set of renames is not globally atomic.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import tempfile

from . import fw


class BundleError(RuntimeError):
    pass


class ConflictError(BundleError):
    """An active file, journal or lock no longer belongs to this transaction."""


class RecoveryRequired(BundleError):
    """Reconnect and roll back this same transaction before starting another."""


class SshRemote:
    """Small filesystem interface using evocode's existing SSH byte transport."""

    def __init__(self, client):
        self.client = client

    def _command(self, command):
        rc, out, err = fw.run(self.client, command)
        if rc:
            raise BundleError("remote command failed (%d): %s: %s" % (rc, command, err.strip()))
        return out

    def read(self, path):
        return fw.get(self.client, path)

    def write(self, path, data):
        fw.put(self.client, data, path)

    def exists(self, path):
        q = shlex.quote(path)
        rc, _out, err = fw.run(self.client, "[ -e %s ] || [ -L %s ]" % (q, q))
        if rc not in (0, 1):
            raise BundleError("cannot inspect %s: %s" % (path, err.strip()))
        return rc == 0

    def metadata(self, path):
        rc, out, err = fw.run(self.client, "ls -ldn %s" % shlex.quote(path))
        if rc:
            if not self.exists(path):
                raise FileNotFoundError(path)
            raise BundleError("cannot stat %s: %s" % (path, err.strip()))
        fields = out.split()
        if len(fields) < 5 or len(fields[0]) < 10:
            raise BundleError("unrecognized ls metadata for %s" % path)
        permissions = fields[0][:10]
        if not re.fullmatch(r"[bcdlps-][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]", permissions):
            raise BundleError("unrecognized permission metadata for %s" % path)
        mode = 0
        for index, bit in enumerate((0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001), 1):
            if permissions[index] not in "-ST":
                mode |= bit
        for index, chars, bit in ((3, "sS", 0o4000), (6, "sS", 0o2000), (9, "tT", 0o1000)):
            if permissions[index] in chars:
                mode |= bit
        try:
            return {"type": {"-": "file", "d": "directory", "l": "symlink"}.get(permissions[0], "other"),
                    "mode": mode, "nlink": int(fields[1]), "uid": int(fields[2]),
                    "gid": int(fields[3]), "size": int(fields[4])}
        except ValueError as exc:
            raise BundleError("unrecognized numeric metadata for %s" % path) from exc

    def mkdir(self, path):
        self._command("mkdir %s" % shlex.quote(path))

    def set_metadata(self, path, metadata):
        q = shlex.quote(path)
        current = _metadata(self.metadata(path), allow_empty=True)
        if (current["uid"], current["gid"]) != (metadata["uid"], metadata["gid"]):
            self._command("chown %d:%d %s" % (metadata["uid"], metadata["gid"], q))
        self._command("chmod %04o %s" % (metadata["mode"], q))

    def rename(self, source, destination):
        self._command("mv %s %s" % (shlex.quote(source), shlex.quote(destination)))

    def remove(self, path):
        self._command("rm %s" % shlex.quote(path))

    def rmdir(self, path):
        q = shlex.quote(path)
        # QNX images may omit rmdir; -prune keeps -remove! on this directory alone.
        self._command("if command -v rmdir >/dev/null 2>&1; then rmdir %s; "
                      "else find %s -prune -type d '-remove!' && [ ! -e %s ] && [ ! -L %s ]; fi"
                      % (q, q, q, q))


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _absolute(path):
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "\0" in path:
        raise BundleError("an absolute remote path is required")
    if str(PurePosixPath(path)) != path or any(p in (".", "..") for p in path.split("/")[1:]):
        raise BundleError("remote paths must be normalized: %r" % path)
    if path == "/":
        raise BundleError("the filesystem root is not a bundle path")
    return path


def stage_paths(path, transaction_id):
    """Return same-directory stages with basenames below QNX4's 48-byte limit."""
    path = PurePosixPath(_absolute(path))
    name = ".evo-" + _sha((transaction_id + "\0" + str(path)).encode("utf-8"))[:20]
    return str(path.with_name(name + ".new")), str(path.with_name(name + ".restore"))


def _layout(paths, backup_root, lock_path, transaction_id):
    if backup_root == lock_path or backup_root.startswith(lock_path + "/") or lock_path.startswith(backup_root + "/"):
        raise BundleError("backup root and lock directory must be separate")
    leaves = [lock_path + "/owner", backup_root + "/" + transaction_id + "/intent.json"]
    for index, path in enumerate(sorted(paths)):
        for root in (backup_root, lock_path):
            if path == root or path.startswith(root + "/") or root.startswith(path + "/"):
                raise BundleError("target overlaps transaction storage or lock: %s" % path)
        stage, restore_stage = stage_paths(path, transaction_id)
        leaves.extend((path, stage, restore_stage,
                       backup_root + "/" + transaction_id + "/%02d.bin" % index))
    if len(leaves) != len(set(leaves)):
        raise BundleError("bundle target and artifact paths overlap")
    if any(right.startswith(left + "/") for left in leaves for right in leaves):
        raise BundleError("a bundle file is also used as a parent directory")


def _state_dir(state_dir):
    path = Path(state_dir).absolute()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", path.name) or path.name in (".", ".."):
        raise BundleError("transaction directory needs a unique ASCII name of at most 48 characters")
    return path


def _json(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _sync_dir(path):
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_once(path, data):
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    except FileExistsError:
        if path.is_symlink() or path.read_bytes() != data:
            raise ConflictError("immutable local artifact differs: %s" % path)
        return
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    _sync_dir(path.parent)


def _record(state_dir, state, error=None):
    value = {"id": state_dir.name, "state": state}
    if error is not None:
        value["error"] = str(error)
    fd, name = tempfile.mkstemp(prefix=".state-", dir=str(state_dir))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_json(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, state_dir / "state.json")
        _sync_dir(state_dir)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return value


def _recorded_state(state_dir):
    path = state_dir / "state.json"
    try:
        if path.is_symlink():
            raise ValueError("state is a symlink")
        value = json.loads(path.read_bytes())
        if not isinstance(value, dict) or value.get("id") != state_dir.name or not isinstance(value.get("state"), str):
            raise ValueError("state id or status differs")
        return value
    except (OSError, TypeError, ValueError) as exc:
        raise ConflictError("a valid recorded local transaction state is required") from exc


@contextlib.contextmanager
def _local_lock(state_dir):
    state_dir.mkdir(parents=True, exist_ok=True)
    _sync_dir(state_dir.parent)
    with (state_dir / ".lock").open("a+b") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ConflictError("another process is using %s" % state_dir) from exc
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def _metadata(value, *, allow_empty=False):
    try:
        result = {key: value[key] for key in ("type", "mode", "uid", "gid", "size", "nlink")}
    except (KeyError, TypeError) as exc:
        raise ConflictError("incomplete file metadata") from exc
    if result["type"] == "-":
        result["type"] = "file"
    if (any(type(result[k]) is not int or result[k] < 0 for k in ("mode", "uid", "gid", "size", "nlink"))
            or result["type"] != "file" or result["nlink"] != 1 or (result["size"] == 0 and not allow_empty)
            or result["mode"] > 0o7777):
        raise ConflictError("expected a %sregular file with one link" % ("" if allow_empty else "nonempty "))
    return result


def _snapshot(remote, path):
    _directory(remote, str(PurePosixPath(path).parent))
    before = _metadata(remote.metadata(path))
    data = remote.read(path)
    after = _metadata(remote.metadata(path))
    if before != after or len(data) != before["size"]:
        raise ConflictError("file changed while reading: %s" % path)
    return data, before


def _new_metadata(entry):
    return dict(entry["metadata"], size=entry["new_size"])


def _classify(remote, entry):
    try:
        data, metadata = _snapshot(remote, entry["path"])
    except FileNotFoundError:
        return "missing"
    except ConflictError:
        return "unknown"
    digest = _sha(data)
    if digest == entry["old_sha256"] and metadata == entry["metadata"]:
        return "old"
    if digest == entry["new_sha256"] and metadata == _new_metadata(entry):
        return "new"
    return "unknown"


def _inspect(remote, intent):
    files = {entry["path"]: _classify(remote, entry) for entry in intent["entries"]}
    values = set(files.values())
    state = next(iter(values)) if len(values) == 1 and values <= {"old", "new"} else "mixed"
    if values - {"old", "new"}:
        state = "conflict"
    elif state == "mixed" and all(files[e["path"]] == "new" or e["old_sha256"] == e["new_sha256"]
                                   for e in intent["entries"]):
        state = "new"
    return {"id": intent["id"], "state": state, "files": files}


def _owner(intent):
    return (intent["id"] + "\n").encode("ascii")


def _directory(remote, path):
    if remote.metadata(path).get("type") not in ("directory", "d"):
        raise ConflictError("transaction directory must be a real directory: %s" % path)


def _owned(remote, intent):
    path = intent["lock_path"] + "/owner"
    try:
        _directory(remote, intent["lock_path"])
        return remote.exists(path) and _snapshot(remote, path)[0] == _owner(intent)
    except (FileNotFoundError, ConflictError):
        return False


def _assert_owned(remote, intent):
    if not _owned(remote, intent):
        raise ConflictError("remote bundle lock is not owned by this transaction")


def _acquire(remote, intent):
    lock = intent["lock_path"]
    if remote.exists(lock):
        _assert_owned(remote, intent)
        return
    remote.mkdir(lock)
    _directory(remote, lock)
    remote.write(lock + "/owner", _owner(intent))
    _assert_owned(remote, intent)


def _release(remote, intent):
    _assert_owned(remote, intent)
    remote.remove(intent["lock_path"] + "/owner")
    remote.rmdir(intent["lock_path"])


def _load(state_dir):
    path = state_dir / "intent.json"
    if path.is_symlink():
        raise ConflictError("transaction intent must not be a symlink")
    raw = path.read_bytes()
    try:
        intent = json.loads(raw)
        if intent["version"] != 1 or intent["id"] != state_dir.name or not intent["entries"]:
            raise ValueError("version, transaction id or empty entries")
        _absolute(intent["lock_path"])
        backup_dir = _absolute(intent["backup_dir"])
        if PurePosixPath(backup_dir).name != intent["id"]:
            raise ValueError("backup directory id")
        paths = []
        for index, entry in enumerate(intent["entries"]):
            path = _absolute(entry["path"])
            paths.append(path)
            _metadata(entry["metadata"])
            stage, restore_stage = stage_paths(path, intent["id"])
            if (entry["local_backup"] != "before/%02d.bin" % index
                    or entry["backup"] != backup_dir + "/%02d.bin" % index
                    or entry["stage"] != stage or entry["restore_stage"] != restore_stage
                    or type(entry["new_size"]) is not int or entry["new_size"] <= 0
                    or any(not re.fullmatch(r"[0-9a-f]{64}", entry[k]) for k in ("old_sha256", "new_sha256"))):
                raise ValueError("entry paths or hashes")
        if paths != sorted(set(paths)):
            raise ValueError("duplicate or unordered targets")
        _layout(paths, str(PurePosixPath(backup_dir).parent), intent["lock_path"], intent["id"])
    except (KeyError, TypeError, ValueError, BundleError) as exc:
        raise ConflictError("invalid transaction intent: %s" % exc) from exc
    return intent, raw


def _fresh(remote, payloads, state_dir, backup_root, lock_path):
    intent = {"version": 1, "id": state_dir.name, "lock_path": lock_path,
              "backup_dir": backup_root + "/" + state_dir.name, "entries": []}
    originals = []
    for index, path in enumerate(sorted(payloads)):
        data, metadata = _snapshot(remote, path)
        originals.append(data)
        stage, restore_stage = stage_paths(path, state_dir.name)
        intent["entries"].append({"path": path, "metadata": metadata,
                                  "old_sha256": _sha(data), "new_sha256": _sha(payloads[path]),
                                  "new_size": len(payloads[path]), "local_backup": "before/%02d.bin" % index,
                                  "backup": intent["backup_dir"] + "/%02d.bin" % index,
                                  "stage": stage, "restore_stage": restore_stage})
    if all(entry["old_sha256"] == entry["new_sha256"] for entry in intent["entries"]):
        raise BundleError("all payloads are already present; refusing to invent a rollback baseline")
    (state_dir / "before").mkdir(exist_ok=True)
    _sync_dir(state_dir)
    for entry, data in zip(intent["entries"], originals):
        _write_once(state_dir / entry["local_backup"], data)
    _write_once(state_dir / "intent.json", _json(intent))
    return intent, _json(intent)


def _check_journal(remote, intent, raw):
    for directory in (str(PurePosixPath(intent["backup_dir"]).parent), intent["backup_dir"]):
        if remote.exists(directory):
            _directory(remote, directory)
    journal = intent["backup_dir"] + "/intent.json"
    if remote.exists(journal) and _snapshot(remote, journal)[0] != raw:
        raise ConflictError("remote transaction journal differs from the immutable local intent")


def _write_verified(remote, path, data, metadata):
    _directory(remote, str(PurePosixPath(path).parent))
    if remote.exists(path):
        _metadata(remote.metadata(path), allow_empty=True)
    remote.write(path, data)
    remote.set_metadata(path, metadata)
    _verify(remote, path, _sha(data), metadata)


def _verify(remote, path, digest, metadata):
    actual, actual_metadata = _snapshot(remote, path)
    if _sha(actual) != digest or actual_metadata != metadata:
        raise ConflictError("staged file failed hash or metadata verification: %s" % path)


def _backup_bytes(remote, state_dir, entry):
    local = state_dir / entry["local_backup"]
    try:
        if not local.is_symlink():
            data = local.read_bytes()
            if _sha(data) == entry["old_sha256"]:
                return data
    except OSError:
        pass
    try:
        data, _metadata_value = _snapshot(remote, entry["backup"])
        if _sha(data) == entry["old_sha256"]:
            return data
    except (OSError, ConflictError):
        pass
    raise ConflictError("neither backup matches the journal for %s" % entry["path"])


def _prepare_backups(remote, state_dir, intent, raw):
    parent = str(PurePosixPath(intent["backup_dir"]).parent)
    for directory in (parent, intent["backup_dir"]):
        if not remote.exists(directory):
            remote.mkdir(directory)
        _directory(remote, directory)
    cleanup_probe = intent["backup_dir"] + "/.rmdir-check"
    if not remote.exists(cleanup_probe):
        remote.mkdir(cleanup_probe)
    _directory(remote, cleanup_probe)
    remote.rmdir(cleanup_probe)
    _check_journal(remote, intent, raw)
    journal = intent["backup_dir"] + "/intent.json"
    if not remote.exists(journal):
        remote.write(journal, raw)
    if _snapshot(remote, journal)[0] != raw:
        raise ConflictError("remote journal read-back failed")
    for entry in intent["entries"]:
        data = _backup_bytes(remote, state_dir, entry)
        if remote.exists(entry["backup"]):
            actual, metadata = _snapshot(remote, entry["backup"])
            if _sha(actual) != entry["old_sha256"] or metadata != entry["metadata"]:
                raise ConflictError("existing remote backup differs: %s" % entry["backup"])
        else:
            _write_verified(remote, entry["backup"], data, entry["metadata"])


def _rollback_locked(remote, state_dir, intent, raw):
    _assert_owned(remote, intent)
    current = _inspect(remote, intent)
    if current["state"] == "conflict":
        raise ConflictError("active files contain unknown bytes or metadata; refusing to overwrite")
    if current["state"] == "old":
        return
    _check_journal(remote, intent, raw)
    # Read and validate EVERY restore source before writing any restore stage.
    originals = [_backup_bytes(remote, state_dir, entry) for entry in intent["entries"]]
    for entry, data in zip(intent["entries"], originals):
        _write_verified(remote, entry["restore_stage"], data, entry["metadata"])
    if _inspect(remote, intent)["state"] == "conflict":
        raise ConflictError("active files changed while preparing rollback")
    for entry in intent["entries"]:
        _assert_owned(remote, intent)
        _verify(remote, entry["restore_stage"], entry["old_sha256"], entry["metadata"])
        if _classify(remote, entry) not in ("old", "new"):
            raise ConflictError("active file changed before rollback: %s" % entry["path"])
        remote.rename(entry["restore_stage"], entry["path"])
        _verify(remote, entry["path"], entry["old_sha256"], entry["metadata"])
    if _inspect(remote, intent)["state"] != "old":
        raise RecoveryRequired("rollback read-back is incomplete")


def _recover(remote, state_dir, intent, raw, original):
    try:
        _rollback_locked(remote, state_dir, intent, raw)
        _release(remote, intent)
    except Exception as recovery:
        _record(state_dir, "recovery_required", "%s; recovery: %s" % (original, recovery))
        error = ConflictError if isinstance(recovery, ConflictError) else RecoveryRequired
        raise error("transaction %s requires recovery: %s" % (intent["id"], recovery)) from original
    _record(state_dir, "rolled_back", original)


def install(remote, payloads, state_dir, *, backup_root, lock_path):
    """Install a complete set, preserving one immutable, fresh rollback baseline.

    Reusing state_dir resumes its original intent; it never snapshots a partially
    installed set as the new baseline. Failures raise BundleError or the original
    transport error after attempting full-set rollback.
    """
    state_dir = _state_dir(state_dir)
    backup_root, lock_path = _absolute(backup_root), _absolute(lock_path)
    if not payloads or any(not isinstance(data, bytes) or not data for data in payloads.values()):
        raise BundleError("payloads must be a nonempty mapping of nonempty bytes")
    for path in payloads:
        _absolute(path)
    _layout(payloads, backup_root, lock_path, state_dir.name)
    with _local_lock(state_dir):
        intent = raw = None
        lock_intent = {"id": state_dir.name, "lock_path": lock_path}
        if (state_dir / "intent.json").exists():
            intent, raw = _load(state_dir)
            if intent["lock_path"] != lock_path or intent["backup_dir"] != backup_root + "/" + state_dir.name:
                raise ConflictError("transaction lock or backup root changed")
            expected = {e["path"]: (e["new_sha256"], e["new_size"]) for e in intent["entries"]}
            if expected != {p: (_sha(data), len(data)) for p, data in payloads.items()}:
                raise ConflictError("payloads differ from the immutable transaction intent")
        prior_recovery = ((state_dir / "state.json").exists()
                          and _recorded_state(state_dir)["state"] == "recovery_required")
        _record(state_dir, "preparing")
        try:
            _acquire(remote, lock_intent)
        except Exception as exc:
            _record(state_dir, "recovery_required" if prior_recovery or not isinstance(exc, ConflictError) else "failed", exc)
            raise
        try:
            if intent is None:
                intent, raw = _fresh(remote, payloads, state_dir, backup_root, lock_path)
            current = _inspect(remote, intent)
            if current["state"] == "conflict":
                raise ConflictError("active files contain unknown bytes or metadata")
            if current["state"] == "new":
                _check_journal(remote, intent, raw)
                for entry in intent["entries"]:
                    _backup_bytes(remote, state_dir, entry)
                _release(remote, intent)
                return _record(state_dir, "installed")
            _prepare_backups(remote, state_dir, intent, raw)
            for entry in intent["entries"]:
                _write_verified(remote, entry["stage"], payloads[entry["path"]], _new_metadata(entry))
            if _inspect(remote, intent)["state"] == "conflict":
                raise ConflictError("active files changed while staging the bundle")
            for entry in intent["entries"]:
                _assert_owned(remote, intent)
                _verify(remote, entry["stage"], entry["new_sha256"], _new_metadata(entry))
                if _classify(remote, entry) not in ("old", "new"):
                    raise ConflictError("active file changed before install: %s" % entry["path"])
                remote.rename(entry["stage"], entry["path"])
                _verify(remote, entry["path"], entry["new_sha256"], _new_metadata(entry))
            for entry in intent["entries"]:
                actual, metadata = _snapshot(remote, entry["path"])
                if _sha(actual) != entry["new_sha256"] or metadata != _new_metadata(entry):
                    raise RecoveryRequired("installed bundle failed read-back")
            _release(remote, intent)
            return _record(state_dir, "installed")
        except Exception as exc:
            if intent is not None:
                _recover(remote, state_dir, intent, raw, exc)
            else:
                try:
                    _release(remote, lock_intent)
                except Exception as cleanup:
                    _record(state_dir, "recovery_required", "%s; lock cleanup: %s" % (exc, cleanup))
                    raise RecoveryRequired("could not release the transaction lock: %s" % cleanup) from exc
                _record(state_dir, "failed", exc)
            raise


def read_intent(state_dir):
    """Read and validate the local transaction journal without connecting to the unit."""
    return _load(_state_dir(state_dir))[0]


def rollback(remote, state_dir, *, check_intent=None):
    """Restore the original complete set; repeated rollback is safe."""
    state_dir = _state_dir(state_dir)
    with _local_lock(state_dir):
        intent, raw = _load(state_dir)
        if check_intent is not None:
            check_intent(intent)
        _acquire(remote, intent)
        try:
            _rollback_locked(remote, state_dir, intent, raw)
            _release(remote, intent)
            return _record(state_dir, "rolled_back")
        except Exception as exc:
            _record(state_dir, "recovery_required", exc)
            if isinstance(exc, ConflictError):
                raise
            raise RecoveryRequired("rollback incomplete; reconnect and retry the same transaction") from exc


def recover_empty_lock(remote, state_dir, *, lock_path):
    """Explicit operator recovery of an empty lock after interrupted setup/release.

    The caller must verify vehicle identity and explicitly confirm that no other
    installer is running. Ownership cannot be established for an empty directory,
    so this function is never called automatically. It only attempts rmdir: any
    owner token, including a partial upload, prevents removal.
    """
    state_dir, lock_path = _state_dir(state_dir), _absolute(lock_path)
    _recorded_state(state_dir)  # Do not create a fresh directory as recovery evidence.
    with _local_lock(state_dir):
        recorded = _recorded_state(state_dir)
        if recorded["state"] not in ("recovery_required", "lock_recovered"):
            raise ConflictError("empty-lock recovery requires a recorded recovery_required transaction")
        if (state_dir / "intent.json").exists() or (state_dir / "intent.json").is_symlink():
            intent, _raw = _load(state_dir)
            if intent["lock_path"] != lock_path:
                raise ConflictError("recovery lock differs from the immutable transaction intent")
        try:
            if remote.exists(lock_path):
                if recorded["state"] != "recovery_required":
                    raise ConflictError("a completed lock recovery cannot authorize removal of another lock")
                _directory(remote, lock_path)
                remote.rmdir(lock_path)
        except Exception as exc:
            if recorded["state"] == "recovery_required":
                _record(state_dir, "recovery_required", "empty-lock recovery failed; no token removed: %s" % exc)
            if isinstance(exc, ConflictError):
                raise
            raise RecoveryRequired("cannot remove the lock; it must be empty and no other installer may be running") from exc
        return _record(state_dir, "lock_recovered")


def status(remote, state_dir):
    """Read-only classification using actual bytes and metadata, never progress logs."""
    state_dir = _state_dir(state_dir)
    intent, raw = _load(state_dir)
    _check_journal(remote, intent, raw)
    result = _inspect(remote, intent)
    result["lock"] = ("owned" if _owned(remote, intent) else "foreign") if remote.exists(intent["lock_path"]) else "absent"
    return result
