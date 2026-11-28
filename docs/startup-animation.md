# Custom NBT EVO startup animation

> **Language:** English · [Русский](startup-animation.ru.md)

This recipe uses the M animation slot on an NBT EVO ID6 running `NBTevo_N18032I`
(`006_016_002`) with a 1280×480 display. The six-second AVI played on the car
after installation with its matching PNG. For another firmware or display,
identify the active slot and inspect the original files before using this recipe.

## Prepare the AVI and PNG

Use FFmpeg with `libx264` and the `scale` filter’s `reset_sar` option. Run the
examples in the same Bash session and stop if a block fails. Replace `input.mp4`
with your edited clip. This example fits the picture without cropping
and produces six seconds by trimming longer clips or holding the last frame of
shorter ones. The PNG comes from the last decoded frame of the AVI.

```bash
media="$PWD/startup-media"
avi=eva_animation_0x01_0x0_0x002_0x00.avi
png=eva_splash_0x01_0x0_0x002_0x00.png
mkdir -p "$media"

ffmpeg -n -i input.mp4 -map 0:v:0 -an -sn -dn \
  -vf 'scale=1280:480:force_original_aspect_ratio=decrease:force_divisible_by=2:reset_sar=1,pad=1280:480:(ow-iw)/2:(oh-ih)/2,fps=25,tpad=stop_mode=clone:stop_duration=6' \
  -t 6 -r 25 -fps_mode cfr -pix_fmt yuv420p \
  -c:v libx264 -profile:v baseline -level:v 3.1 -refs 1 -bf 0 \
  -b:v 1120k -minrate 1120k -maxrate 1120k -bufsize 2240k \
  -x264-params 'nal-hrd=cbr:vbv-maxrate=1120:vbv-bufsize=2240:force-cfr=1' \
  -bsf:v 'h264_metadata=colour_primaries=2:transfer_characteristics=2:matrix_coefficients=2' \
  -vtag H264 "$media/$avi"

ffmpeg -n -ss 5.96 -i "$media/$avi" -frames:v 1 -update 1 "$media/$png"
```

```bash
ffprobe -v error -count_frames \
  -show_entries stream=codec_name,profile,level,codec_tag_string,width,height,pix_fmt,r_frame_rate,has_b_frames,nb_read_frames:format=duration \
  -of compact "$media/$avi"

ffmpeg -hide_banner -i "$media/$avi" -map 0:v:0 -c:v copy \
  -bsf:v trace_headers -frames:v 1 -f null - 2>&1 |
  grep -E 'max_num_ref_frames|bit_rate_scale|bit_rate_value_minus1|cbr_flag'
```

Expect a single H.264 video stream with tag `H264`, Constrained Baseline level
3.1, 1280×480, `yuv420p`, 25 fps, no B-frames and 150 frames in 6 seconds.
The H.264 headers should report `max_num_ref_frames = 1`, `bit_rate_scale = 2`,
`bit_rate_value_minus1[0] = 4374` and `cbr_flag[0] = 1`. This signals
1,120,000 bit/s even if the container reports a slightly different average.
[FFmpeg codec documentation](https://ffmpeg.org/ffmpeg-codecs.html#libx264_002c-libx264rgb)

## Install with evocode

Use evocode with the SSH extra on macOS or Linux. The install checks that the
unit is already coded for the 1280×480 display and `Animation + M`.
Set `NBT_DEV_HOST` to the head unit's dev SSH address and `NBT_DIAG_HOST` to the
HSFZ address on the same car. Set `NBTEVO_OWN_VIN` to your car's VIN and keep
its verified SSH host key in `~/.ssh/known_hosts` or pass `--known-hosts`.
Choose a new local directory outside the repository for each installation.

```bash
state="$HOME/nbt-backups/startup-001"
evocode startup install --host "$NBT_DEV_HOST" --diag-host "$NBT_DIAG_HOST" \
  --avi "$media/$avi" --png "$media/$png" --state-dir "$state"
```

The default dry run checks the media locally. Add `--commit` to save both
originals, verify both staged files on the unit and install the pair. Retain
the whole state directory. If an update fails after a rename, evocode attempts
to restore both originals. Run the following command with the same directory
to preview an explicit rollback, then add `--commit` to restore both files.

```bash
evocode startup rollback --host "$NBT_DEV_HOST" --diag-host "$NBT_DIAG_HOST" \
  --state-dir "$state"
```

Installation and rollback return the asset partition to read-only and leave
iDrive running. Check the animation on the next normal startup. If the state
directory has an `intent.json` and an interrupted operation left an empty
transaction lock, confirm that all installers have stopped before using
`startup rollback --recover-empty-lock --commit` with the same connection
options and state directory.

## Manual installation over SSH

Work on your own head unit over local ENET, with root SSH already available
and a verified SSH host key in `known_hosts`. See the [operator guide](../AGENTS.md)
and [SSH access documentation](root-access.md).

From the repository root, decode the current NCD saved with `evocode read`.
For this recipe, the output should show `Animation` (2) and `M logo` (1).
If the car has a different selection, first use the [coding workflow](../README.md#quickstart)
with the matching CAFD or identify the files for the current slot.

```bash
evocode decode --ncd backup.ncd --catalog catalogs/cafd_00001ef6.full.json \
  --only STARTUP_TYPE STARTUP_EMBLEM
```

Set `NBT_SSH` to the verified SSH target, such as an alias in your SSH config.
If SSH times out on macOS, check that the route to the head unit uses ENET.
On the tested firmware, `on -f /net/hu-omap/` runs the file commands on the
OMAP node. Record the printed backup directory. Continue after the block
succeeds and both local backups match the files the runtime reads.

```bash
NBT_SSH=root@nbt-dev
runtime=/opt/car/data/eva/images
live=/fs/sda0$runtime
backup=$(mktemp -d "$PWD/startup-backup.XXXXXX")

hu() {
  ssh -T -o StrictHostKeyChecking=yes "$NBT_SSH" \
    "on -f /net/hu-omap/ /bin/sh -c '$1'"
}

printf '%s\n' "$backup"
(
  set -euo pipefail
  test "$(hu 'cat /opt/sys/etc/nbt_version.txt' | tr -d '\r')" = NBTevo_N18032I
  hu 'test ! -w /fs/sda0'
  for f in "$avi" "$png"; do
    hu "test -f $live/$f && test ! -L $live/$f && cat $live/$f" > "$backup/$f"
    test -s "$backup/$f"
    hu "cat $runtime/$f" | cmp "$backup/$f" -
  done
)
```

### Install and verify

Run this block after verifying the slot and saving both files. It uploads and
compares both files before replacing either one. Same-directory renames give
each file a new inode and preserve the factory copies under
`/fs/sda0/repository/istep`. The function restores the read-only mount and
compares the installed files byte for byte at both paths.

```bash
install_pair() (
  set -euo pipefail
  payload=$1
  transfer=/tmp/evocode-startup
  suffix=.evocode-new-$$
  remount=0

  test -s "$payload/$avi" && test -s "$payload/$png" || exit 1
  hu "test ! -w /fs/sda0 && umask 077 && mkdir $transfer"

  cleanup() {
    rc=$?
    if [ "$remount" = 1 ]; then
      hu "rm -f $live/$avi$suffix $live/$png$suffix; mount -u -o ro /fs/sda0 && test ! -w /fs/sda0" || rc=1
    fi
    hu "test -d $transfer && test ! -L $transfer && rm -r $transfer" || rc=1
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM

  for f in "$avi" "$png"; do
    hu "test -f $live/$f && test ! -L $live/$f && test ! -e $live/$f$suffix && test ! -L $live/$f$suffix"
    hu "cat > $transfer/$f" < "$payload/$f"
    hu "cat $transfer/$f" | cmp "$payload/$f" -
  done

  remount=1
  hu 'mount -u -o rw /fs/sda0 && test -w /fs/sda0'
  for f in "$avi" "$png"; do
    hu "cp $transfer/$f $live/$f$suffix && chmod 664 $live/$f$suffix"
    hu "cat $live/$f$suffix" | cmp "$payload/$f" -
  done
  hu "mv -f $live/$png$suffix $live/$png && mv -f $live/$avi$suffix $live/$avi"
  hu 'mount -u -o ro /fs/sda0 && test ! -w /fs/sda0'
  remount=0

  for f in "$avi" "$png"; do
    hu "cat $live/$f" | cmp "$payload/$f" -
    hu "cat $runtime/$f" | cmp "$payload/$f" -
  done
)

install_pair "$media"
```

The replacements happen one file at a time. If either replacement or the
read-back fails, verify the SSH connection and mount state. If the interrupted
installation left the partition writable, run `hu 'mount -u -o ro /fs/sda0'`
before retrying. After a connection
failure, inspect any `/tmp/evocode-startup` directory left on the OMAP node.
Clear it only after confirming it belongs to the interrupted installation
and no installer is running. Restore both saved files using the same Bash function.

```bash
install_pair "$backup"
```

Check playback on the next normal startup. An unlock can wake the head unit
before you get in, and the menu can take over the display before the clip ends.
On the tested firmware the custom media worked without a separate signature.
Coding changes still use the normal NCD signing workflow.

The general-purpose `evocode fw install` command replaces one file per call on
the node its SSH shell reaches. The recipe above handles the AVI and PNG
together on the OMAP node.
