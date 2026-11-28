# SPDX-License-Identifier: Apache-2.0
"""Install the verified 1280×480 M startup assets on NBTevo_N18032I."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shlex
import subprocess

from . import fw, fw_bundle

VERSION = "NBTevo_N18032I"
MOUNT = "/fs/sda0"
IMAGES = "/opt/car/data/eva/images"
AVI = MOUNT + IMAGES + "/eva_animation_0x01_0x0_0x002_0x00.avi"
PNG = MOUNT + IMAGES + "/eva_splash_0x01_0x0_0x002_0x00.png"
TARGETS = (AVI, PNG)
BACKUP_ROOT = "/var/opt/evocode-startup"
LOCK = "/tmp/evocode-startup"


def _probe(data):
    result = subprocess.run(
        ["ffprobe", "-v", "error", "-count_frames",
         "-show_entries", "format=format_name:stream=codec_type,codec_name,codec_tag_string,"
         "profile,level,width,height,pix_fmt,has_b_frames,r_frame_rate,refs,nb_read_frames",
         "-of", "json", "-i", "pipe:0"],
        input=data, capture_output=True,
    )
    if result.returncode or result.stderr:
        raise ValueError("invalid startup media: " + result.stderr.decode(errors="replace").strip()[:240])
    probe = json.loads(result.stdout)
    streams = probe.get("streams", [])
    if len(streams) != 1 or streams[0].get("codec_type") != "video":
        raise ValueError("startup media must contain just one video stream")
    stream = streams[0]
    if (stream.get("width"), stream.get("height")) != (1280, 480):
        raise ValueError("startup media must be 1280×480")
    return probe.get("format", {}).get("format_name"), stream


def read_assets(avi_path, png_path):
    avi, png = Path(avi_path).read_bytes(), Path(png_path).read_bytes()
    container, video = _probe(avi)
    expected = {"codec_name": "h264", "codec_tag_string": "H264", "profile": "Constrained Baseline",
                "level": 31, "refs": 1, "has_b_frames": 0, "pix_fmt": "yuv420p", "r_frame_rate": "25/1"}
    if (container != "avi" or any(video.get(key) != value for key, value in expected.items())
            or not video.get("nb_read_frames", "").isdigit() or int(video["nb_read_frames"]) < 1):
        raise ValueError("expected AVI with H264 Constrained Baseline 3.1 at 25 fps, yuv420p, one reference and no B-frames")
    headers = subprocess.run(
        ["ffmpeg", "-hide_banner", "-i", "pipe:0", "-c:v", "copy", "-bsf:v", "trace_headers",
         "-frames:v", "1", "-f", "null", "-"],
        input=avi, capture_output=True,
    )
    hrd = (r"bit_rate_scale\s+0010\s+= 2\b", r"bit_rate_value_minus1\[0\]\s+[01]+\s+= 4374\b",
           r"cbr_flag\[0\]\s+1\s+= 1\b")
    trace = headers.stderr.decode(errors="replace")
    if headers.returncode or not all(re.search(pattern, trace) for pattern in hrd):
        raise ValueError("expected H.264 HRD signalling CBR 1120 kbit/s")
    container, image = _probe(png)
    if container != "png_pipe" or image.get("codec_name") != "png" or image.get("nb_read_frames") != "1":
        raise ValueError("expected a single still PNG")
    return {AVI: avi, PNG: png}


def check_coding(uds):
    startup = uds.read_did(0x3001)
    display = uds.read_did(0x3005)
    if len(startup) <= 62 or startup[62] & 0x7E != 0x0C:
        raise ValueError("the head unit must already use Animation + M (STARTUP_TYPE=2, STARTUP_EMBLEM=1)")
    if len(display) <= 69 or display[69] & 7 != 2:
        raise ValueError("the head unit must use the verified 1280×480 CID coding")


def check_intent(intent):
    if (tuple(entry["path"] for entry in intent["entries"]) != TARGETS or intent["lock_path"] != LOCK
            or intent["backup_dir"] != BACKUP_ROOT + "/" + intent["id"]):
        raise fw_bundle.ConflictError("the transaction is not an NBT EVO M startup animation")


class _OmapShell:
    def __init__(self, client):
        self.client = client

    def exec_command(self, command, **kwargs):
        kwargs.setdefault("timeout", 60)
        return self.client.exec_command("on -f /net/hu-omap/ /bin/sh -c " + shlex.quote(command), **kwargs)


class StartupRemote(fw_bundle.SshRemote):
    def __init__(self, client):
        super().__init__(_OmapShell(client))
        self._restore_mount = False

    def _inode(self, path):
        fields = self._command("ls -di " + shlex.quote(path)).split()
        if not fields or not fields[0].isdigit():
            raise fw_bundle.BundleError("cannot determine the inode of " + path)
        return fields[0]

    def verify_aliases(self):
        for path in TARGETS:
            if self._inode(path) != self._inode(path[len(MOUNT):]):
                raise fw_bundle.BundleError("runtime alias does not point at " + path)

    def _writable(self):
        rc, _, err = fw.run(self.client, "test -w " + MOUNT)
        if rc not in (0, 1):
            raise fw_bundle.BundleError("could not check mount permissions: " + err.strip())
        return rc == 0

    def prepare(self, recovery_id=None):
        version = self.read("/opt/sys/etc/nbt_version.txt").decode().strip()
        if version != VERSION:
            raise fw_bundle.BundleError("expected %s, found %s" % (VERSION, version))
        if " on /fs/sda0 type qnx6" not in self._command("mount"):
            raise fw_bundle.BundleError("expected a QNX6 mount at " + MOUNT)
        self.verify_aliases()
        if self._writable():
            # A reconnect may find our previous transaction interrupted while writable.
            owner = LOCK + "/owner"
            if not recovery_id or not self.exists(owner) or self.read(owner) != (recovery_id + "\n").encode():
                raise fw_bundle.BundleError(MOUNT + " is already writable outside this startup transaction")

    def metadata(self, path):
        info = super().metadata(path)
        if path in TARGETS and info["type"] == "file" and info["nlink"] == 2:
            factory = MOUNT + "/repository/istep" + path[len(MOUNT):]
            if self._inode(path) == self._inode(factory):
                # Only these factory hardlinks are eligible. Rename-over gives the active file a new inode.
                info["nlink"] = 1
        return info

    def write(self, path, data):
        if path.startswith(MOUNT + "/") and not self._restore_mount:
            self._restore_mount = True
            if not self._writable():
                self._command("mount -u -o rw /fs/sda0 && test -w /fs/sda0")
        super().write(path, data)

    def restore_read_only(self):
        if self._restore_mount:
            self._command("mount -u -o ro /fs/sda0 && test ! -w /fs/sda0")
            self._restore_mount = False

    def remove(self, path):
        if path == LOCK + "/owner":
            self._restore_mount = self._restore_mount or self._writable()
            self.restore_read_only()
        super().remove(path)
