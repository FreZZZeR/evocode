# SPDX-License-Identifier: Apache-2.0
"""FSC read diagnostics with a fake HSFZ connection."""
import json
import struct
from contextlib import nullcontext
from io import BytesIO
from unittest.mock import Mock, call

import pytest

from evocode import cli, hsfz


@pytest.mark.parametrize("session_reply, session_error", [
    ("50 03 01 2B 01 F4", ""),
    ("7F 10 22", "UDS 0x10 negative response: 0x22"),
    ("", "unexpected UDS response to 0x10"),
])
def test_fsc_read_reports_unknown_status_and_session_error(monkeypatch, capsys, session_reply, session_error):
    transport = Mock()
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in (session_reply, "7F 31 7E", "71 01 0F 1F AB")]
    monkeypatch.setattr(cli, "Hsfz", lambda host: nullcontext(transport))

    assert cli.main(["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143", "--appno", "0x00A0"]) == 0

    out, err = capsys.readouterr()
    if session_error:
        assert "10 03 failed" in err and session_error in err
    else:
        assert err == ""
    assert "0x0143  read failed (FSC status unknown) / UDS 0x31 negative response: 0x7E" in out
    assert "not present" not in out
    assert "0x00A0  present      ab" in out
    assert transport.request.call_args_list == [
        call(cli.TGT_HU, bytes.fromhex("10 03")),
        call(cli.TGT_HU, bytes.fromhex("31 01 0F 1F 0B 01 43 00 01")),
        call(cli.TGT_HU, bytes.fromhex("31 01 0F 1F 0B 00 A0 00 01")),
    ]


def test_fsc_trace_includes_pending_and_redacts_tokens(monkeypatch, tmp_path):
    private_bytes = b"synthetic-VIN-and-FSC-token"
    replies = [
        (hsfz.CTRL_ACK, b"\x63\xf4" + private_bytes),
        (hsfz.CTRL_DATA, bytes.fromhex("F4 63 10 03")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 7F 10 78")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 50 03 01 2B 01 F4")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 7F 31 7E")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 71 01 0F 1F") + private_bytes),
    ]
    wire = BytesIO(b"".join(struct.pack(">IH", len(body), ctrl) + body for ctrl, body in replies))
    sock = Mock(recv=wire.read)
    monkeypatch.setattr(hsfz.socket, "create_connection", Mock(return_value=sock))
    path = tmp_path / "fsc.jsonl"

    assert cli.main(["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143",
                     "--appno", "0x00A0", "--trace", str(path)]) == 0

    contents = path.read_text()
    events = [json.loads(line) for line in contents.splitlines()]
    assert [(e["direction"], e["uds"], e.get("nrc")) for e in events] == [
        ("tx", "10 03", None),
        ("rx", "7F 10 78", "0x78"),
        ("rx", "50 03 01 2B 01 F4", None),
        ("tx", "31 01 0F 1F 0B 01 43 00 01", None),
        ("rx", "7F 31 7E", "0x7E"),
        ("tx", "31 01 0F 1F 0B 00 A0 00 01", None),
        ("rx", "71 01 0F 1F", None),
    ]
    assert events[0]["source"] == events[1]["target"] == "0xF4"
    assert events[0]["target"] == events[1]["source"] == "0x63"
    timings = [e["elapsed_ms"] for e in events]
    assert 0 <= timings[0] and timings == sorted(timings)
    assert events[-1]["redacted"] and events[-1]["byte_count"] == 4 + len(private_bytes)
    assert private_bytes.decode() not in contents and private_bytes.hex(" ").upper() not in contents
    assert "nbt.invalid" not in contents


def test_fsc_trace_refuses_to_overwrite_existing_file(monkeypatch, tmp_path, capsys):
    connect = Mock()
    monkeypatch.setattr(cli, "Hsfz", connect)
    path = tmp_path / "existing.jsonl"
    path.write_text("existing trace\n")

    assert cli.main(["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143",
                     "--trace", str(path)]) == 2
    assert "cannot create FSC trace" in capsys.readouterr().err
    assert path.read_text() == "existing trace\n"
    connect.assert_not_called()
